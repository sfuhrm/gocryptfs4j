package de.sfuhrm.gocryptfs4j.store.local;

import de.sfuhrm.gocryptfs4j.store.CipherChannel;
import de.sfuhrm.gocryptfs4j.store.CipherNode;
import de.sfuhrm.gocryptfs4j.store.CipherStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessMode;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Collections;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests the local-filesystem-specific regular-file check in
 * {@link PathCipherStore#readSmall} and the secure-directory-stream traversal.
 */
class PathCipherStoreTest {

    @TempDir
    Path tmp;

    @Test
    void posixAttributesOfTheRootAreReadable() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"),
                "POSIX attributes not supported");
        try (PathCipherStore store = new PathCipherStore(dir)) {
            PosixFileAttributes attrs = store.posixAttributes(dir.toString());
            assertNotNull(attrs);
            assertTrue(attrs.isDirectory());
            assertEquals(Files.getPosixFilePermissions(dir), attrs.permissions());
        }
    }

    @Test
    void posixAttributesOfTheRootCanBeSet() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"),
                "POSIX attributes not supported");
        PosixFileAttributes before = Files.readAttributes(dir, PosixFileAttributes.class);
        try (PathCipherStore store = new PathCipherStore(dir)) {
            store.setPosixPermissions(dir.toString(), PosixFilePermissions.fromString("rwx------"));
            store.setPosixOwner(dir.toString(), before.owner());
            store.setPosixGroup(dir.toString(), before.group());
        }
        assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(dir));
    }

    @Test
    void lockRootIsExclusivePerRootAndReleasedOnClose() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore first = new PathCipherStore(dir);
        PathCipherStore second = new PathCipherStore(dir);

        try (AutoCloseable ignored = first.lockRoot()) {
            assertThrows(IOException.class, second::lockRoot,
                    "a second lock on the same root must fail");
        }

        try (AutoCloseable ignored = second.lockRoot()) {
            // The lock is available again after the first handle was closed.
        }
    }

    @Test
    void lockFileIsInsideTheRootAndRemovedOnClose() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        Path lockFile = dir.resolve(RootFileLock.LOCK_FILE_NAME);

        try (AutoCloseable ignored = new PathCipherStore(dir).lockRoot()) {
            assertTrue(Files.isRegularFile(lockFile),
                    "the lock file must live inside the cipher directory");
            assertFalse(Files.exists(tmp.resolve(".cipher.gocryptfs.lock")),
                    "no lock file may be created in the parent directory");
        }

        assertFalse(Files.exists(lockFile),
                "the lock file must be removed when the lock is released");
    }

    @Test
    void lockFileDoesNotRequireAWritableParent() throws Exception {
        Path parent = Files.createDirectory(tmp.resolve("parent"));
        Path dir = Files.createDirectory(parent.resolve("cipher"));
        assumeTrue(Files.getFileStore(parent).supportsFileAttributeView("posix"),
                "parent permissions require a POSIX filesystem");
        Set<PosixFilePermission> original = Files.getPosixFilePermissions(parent);
        try {
            Files.setPosixFilePermissions(parent,
                    PosixFilePermissions.fromString("r-xr-xr-x"));
            try (AutoCloseable ignored = new PathCipherStore(dir).lockRoot()) {
                assertTrue(Files.exists(dir.resolve(RootFileLock.LOCK_FILE_NAME)));
            }
        } finally {
            Files.setPosixFilePermissions(parent, original);
        }
    }

    @Test
    void anExistingLockFileBlocksRegardlessOfAdvisoryLockSupport() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        Files.write(dir.resolve(RootFileLock.LOCK_FILE_NAME),
                "foreign lock".getBytes(StandardCharsets.UTF_8));

        assertThrows(IOException.class, () -> new PathCipherStore(dir).lockRoot(),
                "an existing lock file must block a second writer even if no OS lock is held");
    }

    @Test
    void readSmallReadsRegularFile() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        Path file = dir.resolve("f");
        Files.write(file, "hello".getBytes(StandardCharsets.UTF_8));
        PathCipherStore store = new PathCipherStore(dir);
        assertArrayEquals("hello".getBytes(StandardCharsets.UTF_8),
                store.readSmall(file.toString(), 100));
    }

    @Test
    void readSmallRejectsDirectory() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        assertThrows(IOException.class, () -> store.readSmall(dir.toString(), 100));
    }

    @Test
    void readSmallRejectsFifoWithoutBlocking() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        Path fifo = dir.resolve("fifo");
        int exit = new ProcessBuilder("mkfifo", fifo.toString()).start().waitFor();
        assumeTrue(exit == 0, "mkfifo is not available");
        PathCipherStore store = new PathCipherStore(dir);
        assertThrows(IOException.class, () -> store.readSmall(fifo.toString(), 100));
    }

    @Test
    void readSmallRejectsSymlink() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        Path target = dir.resolve("real");
        Files.write(target, "hello".getBytes(StandardCharsets.UTF_8));
        Path link = dir.resolve("link");
        Files.createSymbolicLink(link, target);
        PathCipherStore store = new PathCipherStore(dir);
        assertThrows(IOException.class, () -> store.readSmall(link.toString(), 100));
    }

    @Test
    void plainCheckAccessRejectsSymlink() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        Path target = dir.resolve("real");
        Files.write(target, "hello".getBytes(StandardCharsets.UTF_8));
        Path link = dir.resolve("link");
        Files.createSymbolicLink(link, target);
        PlainPathStore store = new PlainPathStore(dir);

        assertThrows(IOException.class, () -> store.checkAccess(link.toString(), AccessMode.READ));
        store.checkAccess(target.toString(), AccessMode.READ);
    }

    @Test
    void symlinkedRootIsResolvedToRealPath() throws Exception {
        Path real = Files.createDirectory(tmp.resolve("real"));
        Path vault = tmp.resolve("vault");
        Files.createSymbolicLink(vault, real);

        PathCipherStore store = new PathCipherStore(vault);

        assertEquals(real.toRealPath(), Paths.get(store.root()));
    }

    @Test
    void symlinkedRootStillRejectsIntermediateSymlink() throws Exception {
        Path real = Files.createDirectory(tmp.resolve("real"));
        assumeTrue(secureDirectoryStreamsAvailable(real),
                "filesystem does not provide SecureDirectoryStream");
        Path vault = tmp.resolve("vault");
        Files.createSymbolicLink(vault, real);

        Path outside = Files.createDirectory(tmp.resolve("outside"));
        Files.write(outside.resolve("secret"), "secret".getBytes(StandardCharsets.UTF_8));
        Files.createSymbolicLink(real.resolve("link"), outside);

        PathCipherStore store = new PathCipherStore(vault);
        String root = store.root();

        assertThrows(IOException.class, () -> store.readSmall(root + "/link/secret", 100));
        assertThrows(IOException.class, () -> store.mkdir(root + "/link/sub"));
        assertThrows(IOException.class, () -> store.createSymlink(root + "/link/l", "target"));
    }

    @Test
    void mkdirCreateSymlinkAndReadSymlinkRejectIntermediateSymlink() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(secureDirectoryStreamsAvailable(dir),
                "filesystem does not provide SecureDirectoryStream");
        Path other = Files.createDirectory(dir.resolve("other"));
        Files.createSymbolicLink(other.resolve("l"), Paths.get("target"));
        Files.createSymbolicLink(dir.resolve("link"), other);
        PathCipherStore store = new PathCipherStore(dir);

        assertThrows(IOException.class,
                () -> store.mkdir(dir.resolve("link").resolve("sub").toString()));
        assertThrows(IOException.class,
                () -> store.createSymlink(dir.resolve("link").resolve("s").toString(), "target"));
        assertThrows(IOException.class,
                () -> store.readSymlink(dir.resolve("link").resolve("l").toString()));
    }

    @Test
    void renameReplaceExistingReplacesFile() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path src = dir.resolve("src");
        Files.write(src, "source".getBytes(StandardCharsets.UTF_8));
        Path dst = dir.resolve("dst");
        Files.write(dst, "target".getBytes(StandardCharsets.UTF_8));

        store.rename(src.toString(), dst.toString(), true);

        assertArrayEquals("source".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(dst));
        assertTrue(Files.notExists(src), "source must be moved away");
    }

    @Test
    void renameReplaceExistingPreservesTargetOnFailure() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path src = dir.resolve("src");
        Files.write(src, "source".getBytes(StandardCharsets.UTF_8));
        Path dst = dir.resolve("dst");
        Files.createDirectory(dst);
        Path child = dst.resolve("child");
        Files.write(child, "child".getBytes(StandardCharsets.UTF_8));

        assertThrows(IOException.class, () -> store.rename(src.toString(), dst.toString(), true));

        assertTrue(Files.isDirectory(dst), "target must survive a failed replace");
        assertArrayEquals("child".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(child));
        assertTrue(Files.exists(src), "source must survive a failed replace");
    }

    @Test
    void renameNoReplaceKeepsExistingTarget() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path src = dir.resolve("src");
        Files.write(src, "source".getBytes(StandardCharsets.UTF_8));
        Path dst = dir.resolve("dst");
        Files.write(dst, "target".getBytes(StandardCharsets.UTF_8));

        assertThrows(FileAlreadyExistsException.class,
                () -> store.rename(src.toString(), dst.toString(), false));

        // The create-new rename must leave both files intact.
        assertArrayEquals("target".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(dst));
        assertArrayEquals("source".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(src));
    }

    @Test
    void renameNoReplaceMovesRegularFile() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path src = dir.resolve("src");
        Files.write(src, "source".getBytes(StandardCharsets.UTF_8));
        Path dst = dir.resolve("dst");

        store.rename(src.toString(), dst.toString(), false);

        assertFalse(Files.exists(src), "source must be moved away");
        assertArrayEquals("source".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(dst));
    }

    @Test
    void renameRejectsTargetOutsideRoot() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path src = dir.resolve("src");
        Files.write(src, "source".getBytes(StandardCharsets.UTF_8));
        Path outside = tmp.resolve("outside");
        Files.write(outside, "target".getBytes(StandardCharsets.UTF_8));

        assertThrows(IOException.class,
                () -> store.rename(src.toString(), outside.toString(), true));

        assertArrayEquals("source".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(src));
        assertArrayEquals("target".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(outside));
    }

    @Test
    void rejectsPathOutsideRoot() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        Path sibling = Files.createDirectory(tmp.resolve("sibling"));
        Files.write(sibling.resolve("secret"), "secret".getBytes(StandardCharsets.UTF_8));
        PathCipherStore store = new PathCipherStore(dir);

        assertThrows(IOException.class,
                () -> store.readSmall(sibling.resolve("secret").toString(), 100));
        assertThrows(IOException.class,
                () -> store.stat(dir.resolve("..").resolve("sibling").resolve("secret").toString()));
        assertThrows(IOException.class,
                () -> store.createFile(dir.resolve("..").resolve("evil").toString()));
    }

    @Test
    void writeSmallCreatesNewFile() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        byte[] data = "hello".getBytes(StandardCharsets.UTF_8);

        store.writeSmall(dir.resolve("gocryptfs.conf").toString(), data, false);

        assertArrayEquals(data, Files.readAllBytes(dir.resolve("gocryptfs.conf")));
        assertNoTempFiles(dir);
    }

    @Test
    void writeSmallRefusesToOverwriteWhenAsked() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path conf = dir.resolve("gocryptfs.conf");
        Files.write(conf, "old".getBytes(StandardCharsets.UTF_8));

        assertThrows(FileAlreadyExistsException.class,
                () -> store.writeSmall(conf.toString(), "new".getBytes(StandardCharsets.UTF_8), false));

        assertArrayEquals("old".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(conf));
        assertNoTempFiles(dir);
    }

    @Test
    void writeSmallFallsBackWhenHardLinksAreUnsupported() throws Exception {
        Path zip = tmp.resolve("vault.zip");
        try (FileSystem fs = FileSystems.newFileSystem(
                URI.create("jar:" + zip.toUri()),
                Collections.singletonMap("create", "true"))) {
            Path dir = fs.getPath("/cipher");
            Files.createDirectory(dir);
            PathCipherStore store = new PathCipherStore(dir);
            Path conf = dir.resolve("gocryptfs.conf");
            byte[] data = "hello".getBytes(StandardCharsets.UTF_8);

            store.writeSmall(conf.toString(), data, false);
            assertArrayEquals(data, Files.readAllBytes(conf));
            assertThrows(FileAlreadyExistsException.class,
                    () -> store.writeSmall(conf.toString(),
                            "new".getBytes(StandardCharsets.UTF_8), false));
            assertArrayEquals(data, Files.readAllBytes(conf));
            assertNoTempFiles(dir);

            Path sub = dir.resolve("sub");
            store.mkdir(sub.toString());
            Path diriv = sub.resolve("gocryptfs.diriv");
            store.writeSmall(diriv.toString(), data, false);
            assertArrayEquals(data, Files.readAllBytes(diriv));
            assertNoTempFiles(sub);

            store.writeConfig(conf.toString(), data, true);
            assertArrayEquals(data, Files.readAllBytes(conf));
            assertNoTempFiles(dir);
        }
    }

    @Test
    void writeSmallReplacesContent() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path conf = dir.resolve("gocryptfs.conf");
        store.writeSmall(conf.toString(), "old".getBytes(StandardCharsets.UTF_8), false);

        store.writeSmall(conf.toString(), "new".getBytes(StandardCharsets.UTF_8), true);

        assertArrayEquals("new".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(conf));
        assertNoTempFiles(dir);
    }

    @Test
    void writeConfigCreatesNewFileWithOwnerOnlyPermissions() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null,
                "POSIX attributes are not supported");
        PathCipherStore store = new PathCipherStore(dir);
        Path conf = dir.resolve("gocryptfs.conf");
        byte[] data = "x".getBytes(StandardCharsets.UTF_8);

        store.writeConfig(conf.toString(), data, false);

        assertArrayEquals(data, Files.readAllBytes(conf));
        assertEquals(PosixFilePermissions.fromString("r--------"),
                Files.getPosixFilePermissions(conf));
        assertNoTempFiles(dir);
    }

    @Test
    void writeConfigRefusesToOverwriteWhenAsked() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        PathCipherStore store = new PathCipherStore(dir);
        Path conf = dir.resolve("gocryptfs.conf");
        Files.write(conf, "old".getBytes(StandardCharsets.UTF_8));

        assertThrows(FileAlreadyExistsException.class,
                () -> store.writeConfig(conf.toString(), "new".getBytes(StandardCharsets.UTF_8), false));

        assertArrayEquals("old".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(conf));
        assertNoTempFiles(dir);
    }

    @Test
    void writeConfigReplacesContentAndKeepsPermissions() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null,
                "POSIX attributes are not supported");
        PathCipherStore store = new PathCipherStore(dir);
        Path conf = dir.resolve("gocryptfs.conf");
        store.writeConfig(conf.toString(), "old".getBytes(StandardCharsets.UTF_8), false);

        store.writeConfig(conf.toString(), "new".getBytes(StandardCharsets.UTF_8), true);

        assertArrayEquals("new".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(conf));
        assertEquals(PosixFilePermissions.fromString("r--------"),
                Files.getPosixFilePermissions(conf));
        assertNoTempFiles(dir);
    }

    @Test
    void statOnFilesystemRootDoesNotThrow() throws Exception {
        Path root = Paths.get("/");
        assumeTrue(Files.isDirectory(root), "filesystem root '/' is not a directory");
        PathCipherStore store = new PathCipherStore(root);
        assertTrue(store.stat(root.toString()).isDirectory());
    }

    @Test
    void constructorRejectsMissingRoot() {
        Path missing = tmp.resolve("missing");
        assertThrows(IOException.class, () -> new PathCipherStore(missing));
    }

    @Test
    void constructorRejectsNonDirectoryRoot() throws Exception {
        Path file = Files.createFile(tmp.resolve("file"));
        assertThrows(IOException.class, () -> new PathCipherStore(file));
    }

    @Test
    void isSymlinkSafeIsTrueOnSecureFilesystem() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(secureDirectoryStreamsAvailable(dir),
                "filesystem does not provide SecureDirectoryStream");
        try (PathCipherStore store = new PathCipherStore(dir)) {
            assertTrue(store.isSymlinkSafe());
        }
    }

    @Test
    void requireSymlinkSafeReturnsSecureStore() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(secureDirectoryStreamsAvailable(dir),
                "filesystem does not provide SecureDirectoryStream");
        try (PathCipherStore store = PathCipherStore.requireSymlinkSafe(dir)) {
            assertTrue(store.isSymlinkSafe());
        }
    }

    @Test
    void isSymlinkSafeIsFalseOnNonSecureFilesystem() throws Exception {
        Path zip = tmp.resolve("vault.zip");
        try (FileSystem fs = FileSystems.newFileSystem(
                URI.create("jar:" + zip.toUri()),
                Collections.singletonMap("create", "true"))) {
            Path dir = Files.createDirectory(fs.getPath("/cipher"));
            try (PathCipherStore store = new PathCipherStore(dir)) {
                assertFalse(store.isSymlinkSafe());
            }
        }
    }

    @Test
    void requireSymlinkSafeRejectsNonSecureFilesystem() throws Exception {
        Path zip = tmp.resolve("vault.zip");
        try (FileSystem fs = FileSystems.newFileSystem(
                URI.create("jar:" + zip.toUri()),
                Collections.singletonMap("create", "true"))) {
            Path dir = Files.createDirectory(fs.getPath("/cipher"));
            assertThrows(IOException.class, () -> PathCipherStore.requireSymlinkSafe(dir));
        }
    }

    @Test
    void writableOpenDetachesUnexpectedHardLink() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("unix"),
                "unix attributes are not supported");
        PathCipherStore store = new PathCipherStore(dir);
        Path original = dir.resolve("original");
        Path alias = dir.resolve("alias");
        byte[] data = "original".getBytes(StandardCharsets.UTF_8);
        Files.write(original, data);
        Files.createLink(alias, original);

        byte[] replacement = "replacement".getBytes(StandardCharsets.UTF_8);
        try (CipherChannel channel = store.open(original.toString(), true)) {
            channel.position(0);
            channel.write(ByteBuffer.wrap(replacement));
            channel.truncate(replacement.length);
        }

        assertEquals(1L, linkCount(original), "the opened name must be detached");
        assertEquals(1L, linkCount(alias), "the other name must keep its own inode");
        assertArrayEquals(replacement, Files.readAllBytes(original));
        assertArrayEquals(data, Files.readAllBytes(alias));
    }

    @Test
    void plainWritableOpenDetachesUnexpectedHardLink() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("unix"),
                "unix attributes are not supported");
        PlainPathStore store = new PlainPathStore(dir);
        Path original = dir.resolve("original");
        Path alias = dir.resolve("alias");
        byte[] data = "original".getBytes(StandardCharsets.UTF_8);
        Files.write(original, data);
        Files.createLink(alias, original);

        try (CipherChannel ignored = store.open(original.toString(), true)) {
            // The repair happens before the channel is returned.
        }

        assertEquals(1L, linkCount(original));
        assertEquals(1L, linkCount(alias));
        assertArrayEquals(data, Files.readAllBytes(original));
        assertArrayEquals(data, Files.readAllBytes(alias));
    }

    @Test
    void writableOpenRemovesLeftoverPublishTempLink() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("unix"),
                "unix attributes are not supported");
        PathCipherStore store = new PathCipherStore(dir);
        Path target = dir.resolve("target");
        Path temp = dir.resolve(".gocryptfs-leftover.tmp");
        byte[] data = "content".getBytes(StandardCharsets.UTF_8);
        Files.write(target, data);
        Files.createLink(temp, target);

        try (CipherChannel ignored = store.open(target.toString(), true)) {
            // The repair happens before the channel is returned.
        }

        assertFalse(Files.exists(temp), "the leftover publish name must be removed");
        assertEquals(1L, linkCount(target));
        assertArrayEquals(data, Files.readAllBytes(target));
    }

    @Test
    void secureWritableOpenRemovesPublishTempLinkListedByAbsolutePath() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("unix"),
                "unix attributes are not supported");
        Path target = dir.resolve("target");
        Path temp = dir.resolve(".gocryptfs-leftover.tmp");
        byte[] data = "content".getBytes(StandardCharsets.UTF_8);
        Files.write(target, data);
        Files.createLink(temp, target);

        SecureDirectoryStream<Path> root = mockSecureDirectory();
        SecureDirectoryStream<Path> listing = mockSecureDirectory();
        when(root.newDirectoryStream(Paths.get("."), LinkOption.NOFOLLOW_LINKS))
                .thenReturn(listing);
        when(listing.iterator()).thenReturn(Collections.singletonList(temp).iterator());

        Object key = new Object();
        BasicFileAttributeView targetView = mock(BasicFileAttributeView.class);
        BasicFileAttributes targetAttrs = mock(BasicFileAttributes.class);
        when(targetAttrs.fileKey()).thenReturn(key);
        when(targetView.readAttributes()).thenReturn(targetAttrs);
        when(root.getFileAttributeView(Paths.get("target"), BasicFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS)).thenReturn(targetView);

        Path tempName = Paths.get(".gocryptfs-leftover.tmp");
        BasicFileAttributeView tempView = mock(BasicFileAttributeView.class);
        BasicFileAttributes tempAttrs = mock(BasicFileAttributes.class);
        when(tempAttrs.fileKey()).thenReturn(key);
        when(tempView.readAttributes()).thenReturn(tempAttrs);
        when(root.getFileAttributeView(tempName, BasicFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS)).thenReturn(tempView);

        Mockito.doAnswer(invocation -> {
            Files.delete(dir.resolve(invocation.getArgument(0, Path.class)));
            return null;
        }).when(root).deleteFile(tempName);

        when(root.newByteChannel(Mockito.eq(Paths.get("target")), any()))
                .thenAnswer(invocation -> FileChannel.open(target,
                        StandardOpenOption.READ, StandardOpenOption.WRITE,
                        LinkOption.NOFOLLOW_LINKS));

        PathCipherStore store = new PathCipherStore(dir, root);
        try (CipherChannel ignored = store.open(target.toString(), true)) {
            // The repair happens before the channel is returned.
        }

        assertFalse(Files.exists(temp), "the leftover publish name must be removed");
        verify(root).deleteFile(tempName);
        assertArrayEquals(data, Files.readAllBytes(target));
    }

    @Test
    void readOnlyOpenLeavesHardLinkUntouched() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("cipher"));
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("unix"),
                "unix attributes are not supported");
        PathCipherStore store = new PathCipherStore(dir);
        Path original = dir.resolve("original");
        Path alias = dir.resolve("alias");
        Files.write(original, "original".getBytes(StandardCharsets.UTF_8));
        Files.createLink(alias, original);

        try (CipherChannel ignored = store.open(original.toString(), false)) {
            // A read-only open must not write to the ciphertext directory.
        }

        assertEquals(2L, linkCount(original));
    }

    private static long linkCount(Path p) throws IOException {
        return ((Number) Files.getAttribute(p, "unix:nlink", LinkOption.NOFOLLOW_LINKS))
                .longValue();
    }

    private static void assertNoTempFiles(Path dir) throws IOException {
        try (java.util.stream.Stream<Path> entries = Files.list(dir)) {
            assertTrue(entries.noneMatch(p -> p.getFileName().toString().startsWith(".gocryptfs-")),
                    "leftover temporary file in " + dir);
        }
    }

    private static boolean secureDirectoryStreamsAvailable(Path dir) throws IOException {
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            return ds instanceof SecureDirectoryStream;
        }
    }

    @SuppressWarnings("unchecked")
    private static SecureDirectoryStream<Path> mockSecureDirectory() {
        return (SecureDirectoryStream<Path>) mock(SecureDirectoryStream.class);
    }

    @Test
    void secureStatTraversesIntermediateDirectoriesWithoutFollowingSymlinks() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        SecureDirectoryStream<Path> sub = mockSecureDirectory();
        when(root.newDirectoryStream(Paths.get("d"), LinkOption.NOFOLLOW_LINKS)).thenReturn(sub);
        BasicFileAttributeView view = mock(BasicFileAttributeView.class);
        BasicFileAttributes attrs = mock(BasicFileAttributes.class);
        when(attrs.isRegularFile()).thenReturn(true);
        when(view.readAttributes()).thenReturn(attrs);
        when(sub.getFileAttributeView(Paths.get("f"), BasicFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS)).thenReturn(view);

        PathCipherStore store = new PathCipherStore(tmp.resolve("cipher"), root);
        CipherNode node = store.stat(tmp.resolve("cipher").resolve("d").resolve("f").toString());

        assertTrue(node.isRegularFile());
        verify(root).newDirectoryStream(Paths.get("d"), LinkOption.NOFOLLOW_LINKS);
        verify(sub).getFileAttributeView(Paths.get("f"), BasicFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS);
        verify(sub).close();
    }

    @Test
    void secureTraversalRejectsSymlinkIntermediateDirectory() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        when(root.newDirectoryStream(Paths.get("d"), LinkOption.NOFOLLOW_LINKS))
                .thenThrow(new IOException("symlink"));
        PathCipherStore store = new PathCipherStore(tmp.resolve("cipher"), root);

        assertThrows(IOException.class,
                () -> store.stat(tmp.resolve("cipher").resolve("d").resolve("f").toString()));
        verify(root).newDirectoryStream(Paths.get("d"), LinkOption.NOFOLLOW_LINKS);
    }

    @Test
    void secureReadSmallOpensFinalComponentWithNoFollow() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        SecureDirectoryStream<Path> sub = mockSecureDirectory();
        when(root.newDirectoryStream(Paths.get("d"), LinkOption.NOFOLLOW_LINKS)).thenReturn(sub);
        BasicFileAttributeView view = mock(BasicFileAttributeView.class);
        BasicFileAttributes attrs = mock(BasicFileAttributes.class);
        when(attrs.isRegularFile()).thenReturn(true);
        when(view.readAttributes()).thenReturn(attrs);
        when(sub.getFileAttributeView(Paths.get("f"), BasicFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS)).thenReturn(view);
        SeekableByteChannel channel = mock(SeekableByteChannel.class);
        when(channel.read(any(ByteBuffer.class))).thenReturn(-1);
        when(sub.newByteChannel(Mockito.eq(Paths.get("f")), any())).thenReturn(channel);

        PathCipherStore store = new PathCipherStore(tmp.resolve("cipher"), root);
        byte[] data = store.readSmall(
                tmp.resolve("cipher").resolve("d").resolve("f").toString(), 100);

        assertEquals(0, data.length);
        ArgumentCaptor<Set> options = ArgumentCaptor.forClass(Set.class);
        verify(sub).newByteChannel(Mockito.eq(Paths.get("f")), options.capture());
        assertTrue(options.getValue().contains(LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void secureListOnRootOpensFreshRootHandle() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        SecureDirectoryStream<Path> fresh = mockSecureDirectory();
        when(root.newDirectoryStream(Paths.get("."), LinkOption.NOFOLLOW_LINKS)).thenReturn(fresh);
        when(fresh.iterator()).thenReturn(Collections.<Path>emptyIterator());
        PathCipherStore store = new PathCipherStore(tmp.resolve("cipher"), root);

        assertTrue(store.list(store.root()).isEmpty());

        verify(root).newDirectoryStream(Paths.get("."), LinkOption.NOFOLLOW_LINKS);
        verify(root, never()).iterator();
        verify(fresh).close();
    }

    @Test
    void secureListSkipsEntryThatDisappears() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        SecureDirectoryStream<Path> fresh = mockSecureDirectory();
        when(root.newDirectoryStream(Paths.get("."), LinkOption.NOFOLLOW_LINKS)).thenReturn(fresh);

        Path ghost = Paths.get("ghost");
        when(fresh.iterator()).thenReturn(Collections.singletonList(ghost).iterator());

        BasicFileAttributeView view = mock(BasicFileAttributeView.class);
        when(view.readAttributes()).thenThrow(new NoSuchFileException("ghost"));
        when(fresh.getFileAttributeView(ghost, BasicFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS)).thenReturn(view);

        PathCipherStore store = new PathCipherStore(tmp.resolve("cipher"), root);
        assertTrue(store.list(store.root()).isEmpty(),
                "a disappearing entry must be skipped, not abort the listing");
    }

    @Test
    void secureOpenRejectsNonFileChannelInsteadOfFallingBack() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        CipherStore delegate = mock(CipherStore.class);
        Path cipher = tmp.resolve("cipher");
        SecurePathStore store = new SecurePathStore(delegate, cipher, root);
        SeekableByteChannel channel = mock(SeekableByteChannel.class);
        when(root.newByteChannel(Mockito.eq(Paths.get("f")), any())).thenReturn(channel);

        String name = cipher.resolve("f").toString();
        assertThrows(IOException.class, () -> store.open(name, false));

        verify(channel).close();
        verify(delegate, never()).open(any(), anyBoolean());
    }

    @Test
    void secureWriteSmallWithoutOverwriteDelegatesToPlainStore() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        CipherStore delegate = mock(CipherStore.class);
        Path cipher = tmp.resolve("cipher");
        SecurePathStore store = new SecurePathStore(delegate, cipher, root);
        byte[] data = "x".getBytes(StandardCharsets.UTF_8);
        String name = cipher.resolve("f").toString();

        store.writeSmall(name, data, false);

        verify(delegate).writeSmall(name, data, false);
        verify(root, never()).move(any(), any(), any());
    }

    @Test
    void secureWriteConfigOverwriteUsesPinnedRootHandle() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        CipherStore delegate = mock(CipherStore.class);
        Path cipher = tmp.resolve("cipher");
        SecurePathStore store = new SecurePathStore(delegate, cipher, root);
        byte[] data = "x".getBytes(StandardCharsets.UTF_8);
        String name = cipher.resolve("gocryptfs.conf").toString();

        SeekableByteChannel channel = mock(SeekableByteChannel.class);
        when(channel.write(any(ByteBuffer.class))).thenAnswer(inv -> {
            ByteBuffer buf = inv.getArgument(0);
            int n = buf.remaining();
            buf.position(buf.limit());
            return n;
        });
        when(root.newByteChannel(any(Path.class), any(), any(FileAttribute.class)))
                .thenReturn(channel);

        store.writeConfig(name, data, true);

        verify(delegate, never()).writeConfig(any(), any(), anyBoolean());
        verify(root).newByteChannel(any(Path.class), any(), any(FileAttribute.class));
        verify(root).move(any(Path.class), Mockito.eq(root), Mockito.eq(Paths.get("gocryptfs.conf")));
    }

    @Test
    @SuppressWarnings({"rawtypes", "unchecked"})
    void secureWriteConfigCreatesTempWithOwnerOnlyPermissions() throws Exception {
        SecureDirectoryStream<Path> root = mockSecureDirectory();
        CipherStore delegate = mock(CipherStore.class);
        Path cipher = tmp.resolve("cipher");
        SecurePathStore store = new SecurePathStore(delegate, cipher, root);
        byte[] data = "x".getBytes(StandardCharsets.UTF_8);
        String name = cipher.resolve("gocryptfs.conf").toString();

        SeekableByteChannel channel = mock(SeekableByteChannel.class);
        when(channel.write(any(ByteBuffer.class))).thenAnswer(inv -> {
            ByteBuffer buf = inv.getArgument(0);
            int n = buf.remaining();
            buf.position(buf.limit());
            return n;
        });
        when(root.newByteChannel(any(Path.class), any(), any(FileAttribute.class)))
                .thenReturn(channel);

        store.writeConfig(name, data, true);

        // The temporary file must be created with the intended permissions so
        // the config blob is never written to a umask-0644 file.
        ArgumentCaptor<FileAttribute> attr = ArgumentCaptor.forClass(FileAttribute.class);
        verify(root).newByteChannel(any(Path.class), any(), attr.capture());
        assertEquals("posix:permissions", attr.getValue().name());
        assertEquals(PosixFilePermissions.fromString("r--------"), attr.getValue().value());
    }
}
