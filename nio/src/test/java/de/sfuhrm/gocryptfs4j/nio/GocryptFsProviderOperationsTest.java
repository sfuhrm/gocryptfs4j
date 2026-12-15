package de.sfuhrm.gocryptfs4j.nio;

import de.sfuhrm.gocryptfs4j.store.local.PathCipherStore;

import de.sfuhrm.gocryptfs4j.core.GocryptFs;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotLinkException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.DosFileAttributeView;
import java.nio.file.attribute.DosFileAttributes;
import java.nio.file.attribute.FileOwnerAttributeView;
import java.nio.file.attribute.FileStoreAttributeView;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Covers the {@code FileStore}, attribute-view and copy/move operations of the
 * NIO provider. A single provider filesystem is shared to keep the scrypt setup
 * cost low; tests use unique names so they stay independent.
 */
class GocryptFsProviderOperationsTest {

    private static Path cipherDir;
    private static FileSystem nio;

    @BeforeAll
    static void setUp() throws IOException {
        cipherDir = Files.createTempDirectory("gocryptfs-ops-");
        try (GocryptFs fs = GocryptFs.create(new PathCipherStore(cipherDir), "pw".toCharArray())) {
            fs.mkdir("/dir");
            fs.createFile("/file.txt");
            fs.write("/file.txt", 0, "abc".getBytes(StandardCharsets.UTF_8));
            fs.createSymlink("/link", "/file.txt");
        }
        nio = new GocryptFsProvider().newFileSystem(cipherDir, "pw".toCharArray());
    }

    @AfterAll
    static void tearDown() throws IOException {
        if (nio != null) {
            nio.close();
        }
        deleteRecursively(cipherDir);
    }

    @Test
    void fileStore() throws IOException {
        FileStore store = Files.getFileStore(nio.getPath("/"));
        assertEquals("gocryptfs", store.name());
        assertEquals("gocryptfs", store.type());
        assertEquals(Files.getFileStore(cipherDir).isReadOnly(), store.isReadOnly());
        assertTrue(store.supportsFileAttributeView(BasicFileAttributeView.class));
        assertTrue(store.supportsFileAttributeView("basic"));
        boolean posix = Files.getFileStore(cipherDir).supportsFileAttributeView("posix");
        assertEquals(posix, store.supportsFileAttributeView(PosixFileAttributeView.class));
        assertEquals(posix, store.supportsFileAttributeView("posix"));
        assertEquals(posix, store.supportsFileAttributeView(FileOwnerAttributeView.class));
        assertEquals(posix, store.supportsFileAttributeView("owner"));
        assertNull(store.getFileStoreAttributeView(FileStoreAttributeView.class));
        assertTrue(store.getTotalSpace() >= 0);
        assertTrue(store.getUsableSpace() >= 0);
        assertTrue(store.getUnallocatedSpace() >= 0);
        assertEquals(store.getTotalSpace(), store.getAttribute("totalSpace"));
        assertEquals(store.getUsableSpace(), store.getAttribute("usableSpace"));
        assertEquals(store.getUnallocatedSpace(), store.getAttribute("unallocatedSpace"));
        assertNull(store.getAttribute("unknown"));
    }

    @Test
    void basicAttributeView() throws IOException {
        Path file = nio.getPath("/file.txt");
        BasicFileAttributeView view = Files.getFileAttributeView(file, BasicFileAttributeView.class);
        assertNotNull(view);
        assertEquals("basic", view.name());

        BasicFileAttributes attrs = view.readAttributes();
        assertTrue(attrs.isRegularFile());
        assertFalse(attrs.isDirectory());
        assertFalse(attrs.isSymbolicLink());
        assertFalse(attrs.isOther());
        assertEquals(3L, attrs.size());
        assertNotNull(attrs.creationTime());
        assertNotNull(attrs.lastAccessTime());
        assertNotNull(attrs.lastModifiedTime());
        attrs.fileKey();

        FileTime time = FileTime.fromMillis(System.currentTimeMillis() - 60_000);
        view.setTimes(time, null, null);
        assertEquals(time.toMillis(), Files.getLastModifiedTime(file).toMillis());
    }

    @Test
    void attributesByName() throws IOException {
        Path file = nio.getPath("/file.txt");
        Map<String, Object> attrs = Files.readAttributes(file,
                "size,isRegularFile,isDirectory,isSymbolicLink,isOther,"
                        + "creationTime,lastModifiedTime,lastAccessTime");
        assertEquals(3L, attrs.get("size"));
        assertEquals(Boolean.TRUE, attrs.get("isRegularFile"));
        assertEquals(Boolean.FALSE, attrs.get("isDirectory"));
        assertEquals(Boolean.FALSE, attrs.get("isSymbolicLink"));
        assertEquals(Boolean.FALSE, attrs.get("isOther"));
        assertNotNull(attrs.get("creationTime"));
        assertNotNull(attrs.get("lastModifiedTime"));
        assertNotNull(attrs.get("lastAccessTime"));

        Map<String, Object> prefixed = Files.readAttributes(file, "basic:size");
        assertEquals(3L, prefixed.get("size"));
        assertFalse(prefixed.containsKey("basic:size"));

        Map<String, Object> followed = Files.readAttributes(nio.getPath("/link"),
                "isSymbolicLink,isRegularFile");
        assertEquals(Boolean.FALSE, followed.get("isSymbolicLink"));
        assertEquals(Boolean.TRUE, followed.get("isRegularFile"));

        Map<String, Object> link = Files.readAttributes(nio.getPath("/link"),
                "isSymbolicLink,isRegularFile", LinkOption.NOFOLLOW_LINKS);
        assertEquals(Boolean.TRUE, link.get("isSymbolicLink"));
        assertEquals(Boolean.FALSE, link.get("isRegularFile"));

        assertThrows(IllegalArgumentException.class, () -> Files.readAttributes(file, "bogus"));
    }

    @Test
    void readAttributesWildcardAndViews() throws IOException {
        Path file = nio.getPath("/file.txt");

        Map<String, Object> all = Files.readAttributes(file, "*");
        assertEquals(3L, all.get("size"));
        assertTrue(all.containsKey("fileKey"));
        assertTrue(all.containsKey("isRegularFile"));
        assertEquals(Boolean.FALSE, all.get("isDirectory"));

        Map<String, Object> basicAll = Files.readAttributes(file, "basic:*");
        assertEquals(all.keySet(), basicAll.keySet());

        Map<String, Object> posixSize = Files.readAttributes(file, "posix:size");
        assertEquals(3L, posixSize.get("size"));

        assertThrows(UnsupportedOperationException.class,
                () -> Files.readAttributes(file, "bogus:*"));
        assertThrows(UnsupportedOperationException.class,
                () -> Files.readAttributes(file, "dos:size"));
        assertThrows(IllegalArgumentException.class,
                () -> Files.readAttributes(file, "size,bogus"));
        assertThrows(IllegalArgumentException.class,
                () -> Files.readAttributes(file, "basic:"));
    }

    @Test
    void readAttributesFollowsSymbolicLink() throws IOException {
        Path link = nio.getPath("/link");

        BasicFileAttributes followed = Files.readAttributes(link, BasicFileAttributes.class);
        assertTrue(followed.isRegularFile());
        assertFalse(followed.isSymbolicLink());
        assertEquals(3L, followed.size());

        BasicFileAttributes notFollowed = Files.readAttributes(link, BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        assertTrue(notFollowed.isSymbolicLink());
        assertFalse(notFollowed.isRegularFile());
    }

    @Test
    void fileChecksFollowSymbolicLink() throws IOException {
        Path link = nio.getPath("/link");
        assertTrue(Files.isRegularFile(link));
        assertFalse(Files.isDirectory(link));
        assertEquals(3L, Files.size(link));
        assertTrue(Files.exists(link));
        assertFalse(Files.isRegularFile(link, LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isSymbolicLink(link));
        assertTrue(Files.isSameFile(link, nio.getPath("/file.txt")));
    }

    @Test
    void directorySymlinkIsFollowed() throws IOException {
        Path dir = nio.getPath("/follow-dir");
        Files.createDirectory(dir);
        Files.write(dir.resolve("inside.txt"), "x".getBytes(StandardCharsets.UTF_8));
        Path link = nio.getPath("/follow-dir-link");
        Files.createSymbolicLink(link, dir);

        assertTrue(Files.isDirectory(link));
        assertTrue(Files.isExecutable(link));
        assertEquals("x", new String(
                Files.readAllBytes(link.resolve("inside.txt")), StandardCharsets.UTF_8));
        try (java.util.stream.Stream<Path> children = Files.list(link)) {
            assertEquals(1, children.count());
        }
    }

    @Test
    void newByteChannelFollowsSymbolicLink() throws IOException {
        Path link = nio.getPath("/link");
        try (java.nio.channels.SeekableByteChannel channel = Files.newByteChannel(
                link, StandardOpenOption.READ)) {
            java.nio.ByteBuffer buffer = java.nio.ByteBuffer.allocate(8);
            assertEquals(3, channel.read(buffer));
            assertEquals("abc", new String(buffer.array(), 0, 3, StandardCharsets.UTF_8));
        }
    }

    @Test
    void attributeViewFollowsSymbolicLink() throws IOException {
        Path link = nio.getPath("/link");

        BasicFileAttributeView followed = Files.getFileAttributeView(
                link, BasicFileAttributeView.class);
        assertFalse(followed.readAttributes().isSymbolicLink());
        assertTrue(followed.readAttributes().isRegularFile());

        BasicFileAttributeView notFollowed = Files.getFileAttributeView(
                link, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        assertTrue(notFollowed.readAttributes().isSymbolicLink());
        assertFalse(notFollowed.readAttributes().isRegularFile());
    }

    @Test
    void setAttributeFollowsSymbolicLink() throws IOException {
        Path link = nio.getPath("/link");
        FileTime time = FileTime.fromMillis(System.currentTimeMillis() - 300_000);
        Files.setAttribute(link, "lastModifiedTime", time);

        assertEquals(time.toMillis(),
                Files.getLastModifiedTime(nio.getPath("/file.txt")).toMillis());
    }

    @Test
    void danglingSymbolicLinkIsFollowed() throws IOException {
        Path link = nio.getPath("/dangling-follow");
        Files.createSymbolicLink(link, nio.getPath("/nowhere"));

        assertFalse(Files.exists(link));
        assertTrue(Files.exists(link, LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isSymbolicLink(link));
        assertThrows(NoSuchFileException.class,
                () -> Files.readAttributes(link, BasicFileAttributes.class));
    }

    @Test
    void setAttributes() throws IOException {
        Path file = nio.getPath("/setattr.txt");
        Files.write(file, "x".getBytes(StandardCharsets.UTF_8));

        FileTime time = FileTime.fromMillis(System.currentTimeMillis() - 120_000);
        Files.setAttribute(file, "lastModifiedTime", time);
        Files.setAttribute(file, "basic:lastAccessTime", time);
        Files.setAttribute(file, "basic:creationTime", time);
        assertEquals(time.toMillis(), Files.getLastModifiedTime(file).toMillis());

        assertThrows(IllegalArgumentException.class,
                () -> Files.setAttribute(file, "bogus", time));
        assertThrows(IllegalArgumentException.class,
                () -> Files.setAttribute(file, "basic:bogus", time));
        assertThrows(IllegalArgumentException.class,
                () -> Files.setAttribute(file, "size", 1L));
        assertThrows(UnsupportedOperationException.class,
                () -> Files.setAttribute(file, "dos:hidden", true));
        assertThrows(ClassCastException.class,
                () -> Files.setAttribute(file, "lastModifiedTime", "not-a-time"));
    }

    @Test
    void unsupportedAttributeViews() throws IOException {
        Path file = nio.getPath("/file.txt");
        assertNull(Files.getFileAttributeView(file, DosFileAttributeView.class));
        assertThrows(UnsupportedOperationException.class,
                () -> Files.readAttributes(file, DosFileAttributes.class));
    }

    @Test
    void rootAttributes() throws IOException {
        Path root = nio.getPath("/");
        assertTrue(Files.isDirectory(root));
        assertTrue(Files.readAttributes(root, BasicFileAttributes.class).isDirectory());
        try (Stream<Path> walk = Files.walk(root)) {
            assertEquals(root, walk.findFirst().orElse(null));
        }
    }

    @Test
    void posixAttributes() throws IOException {
        assumeTrue(posixSupported());
        Path file = nio.getPath("/file.txt");

        PosixFileAttributes attrs = Files.readAttributes(file, PosixFileAttributes.class);
        assertNotNull(attrs.owner());
        assertNotNull(attrs.group());
        assertNotNull(attrs.permissions());
        assertTrue(attrs.isRegularFile());
        assertEquals(3L, attrs.size());

        assertTrue(nio.supportedFileAttributeViews().contains("basic"));
        assertTrue(nio.supportedFileAttributeViews().contains("posix"));
        assertTrue(nio.supportedFileAttributeViews().contains("owner"));
        assertNotNull(Files.getFileAttributeView(file, PosixFileAttributeView.class));
        assertNotNull(Files.getFileAttributeView(file, FileOwnerAttributeView.class));
        assertNotNull(Files.getOwner(file));
    }

    @Test
    void posixReadAttributesByName() throws IOException {
        assumeTrue(posixSupported());
        Path file = nio.getPath("/file.txt");

        Map<String, Object> perms = Files.readAttributes(file, "posix:permissions");
        assertTrue(perms.get("permissions") instanceof Set);

        Map<String, Object> all = Files.readAttributes(file, "posix:*");
        assertTrue(all.containsKey("permissions"));
        assertTrue(all.containsKey("owner"));
        assertTrue(all.containsKey("group"));
        assertTrue(all.containsKey("size"));
        assertTrue(all.containsKey("fileKey"));

        Map<String, Object> owner = Files.readAttributes(file, "owner:owner");
        assertNotNull(owner.get("owner"));

        assertThrows(IllegalArgumentException.class,
                () -> Files.readAttributes(file, "owner:size"));
        assertThrows(IllegalArgumentException.class,
                () -> Files.readAttributes(file, "basic:permissions"));
    }

    @Test
    void posixSetAttribute() throws IOException {
        assumeTrue(posixSupported());
        Path file = nio.getPath("/posix.txt");
        Files.write(file, "x".getBytes(StandardCharsets.UTF_8));

        Set<PosixFilePermission> perms = PosixFilePermissions.fromString("rw-------");
        Files.setAttribute(file, "posix:permissions", perms);
        assertEquals(perms, Files.getPosixFilePermissions(file));

        UserPrincipal owner = Files.getOwner(file);
        Files.setAttribute(file, "posix:owner", owner);
        Files.setAttribute(file, "owner:owner", owner);
        GroupPrincipal group = Files.readAttributes(file, PosixFileAttributes.class).group();
        Files.setAttribute(file, "posix:group", group);

        FileTime time = FileTime.fromMillis(System.currentTimeMillis() - 60_000);
        Files.setAttribute(file, "posix:lastModifiedTime", time);
        assertEquals(time.toMillis(), Files.getLastModifiedTime(file).toMillis());

        assertThrows(IllegalArgumentException.class,
                () -> Files.setAttribute(file, "posix:size", 1L));
        assertThrows(IllegalArgumentException.class,
                () -> Files.setAttribute(file, "owner:size", 1L));
        assertThrows(IllegalArgumentException.class,
                () -> Files.setAttribute(file, "basic:permissions", perms));
    }

    @Test
    void createFileWithAttributes() throws IOException {
        assumeTrue(posixSupported());
        Path file = nio.getPath("/attrs-createfile.txt");
        Set<PosixFilePermission> permissions = PosixFilePermissions.fromString("rw-r--r--");
        Files.createFile(file, PosixFilePermissions.asFileAttribute(permissions));
        assertEquals(permissions, Files.getPosixFilePermissions(file));

        Path readOnly = nio.getPath("/attrs-readonly.txt");
        Set<PosixFilePermission> readOnlyPermissions = PosixFilePermissions.fromString("r--r--r--");
        Files.createFile(readOnly, PosixFilePermissions.asFileAttribute(readOnlyPermissions));
        assertEquals(readOnlyPermissions, Files.getPosixFilePermissions(readOnly));
    }

    @Test
    void createChannelWithAttributes() throws IOException {
        assumeTrue(posixSupported());
        Path file = nio.getPath("/attrs-channel.txt");
        Set<PosixFilePermission> permissions = PosixFilePermissions.fromString("rw-------");
        try (java.nio.channels.SeekableByteChannel channel = Files.newByteChannel(file,
                EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                PosixFilePermissions.asFileAttribute(permissions))) {
            channel.write(java.nio.ByteBuffer.wrap("x".getBytes(StandardCharsets.UTF_8)));
        }
        assertEquals(permissions, Files.getPosixFilePermissions(file));
    }

    @Test
    void createDirectoryWithAttributes() throws IOException {
        assumeTrue(posixSupported());
        Path dir = nio.getPath("/attrs-dir");
        Set<PosixFilePermission> permissions = PosixFilePermissions.fromString("rwx------");
        Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(permissions));
        assertEquals(permissions, Files.getPosixFilePermissions(dir));
    }

    private static boolean posixSupported() throws IOException {
        return Files.getFileStore(cipherDir).supportsFileAttributeView("posix");
    }

    @Test
    void accessAndIdentity() throws IOException {
        Path file = nio.getPath("/file.txt");
        Path dir = nio.getPath("/dir");
        assertTrue(Files.isReadable(file));
        assertTrue(Files.isWritable(file));
        assertFalse(Files.isExecutable(file));
        assertTrue(Files.isExecutable(dir));
        assertFalse(Files.isHidden(file));

        Path hidden = nio.getPath("/.hidden");
        Files.write(hidden, new byte[0]);
        assertTrue(Files.isHidden(hidden));

        assertTrue(Files.isSameFile(file, file));
        assertFalse(Files.isSameFile(file, dir));
    }

    @Test
    void checkAccessReflectsPermissions() throws IOException {
        assumeTrue(posixSupported());
        assumeFalse("root".equals(System.getProperty("user.name")));
        Path file = nio.getPath("/access-ro.txt");
        Files.write(file, "x".getBytes(StandardCharsets.UTF_8));
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("r--r--r--"));

        assertTrue(Files.isReadable(file));
        assertFalse(Files.isWritable(file));
        assertFalse(Files.isExecutable(file));
    }

    @Test
    void copyAndMove() throws IOException {
        Path source = nio.getPath("/copy-src.txt");
        Files.write(source, "data".getBytes(StandardCharsets.UTF_8));

        Path target = nio.getPath("/copy-dst.txt");
        Files.copy(source, target);
        assertArrayEquals("data".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(target));

        assertThrows(FileAlreadyExistsException.class, () -> Files.copy(source, target));
        Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING);
        assertArrayEquals("data".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(target));

        Path moved = nio.getPath("/copy-moved.txt");
        Files.move(target, moved);
        assertFalse(Files.exists(target));
        assertTrue(Files.exists(moved));

        assertThrows(AtomicMoveNotSupportedException.class,
                () -> Files.move(moved, nio.getPath("/copy-atomic.txt"),
                        StandardCopyOption.ATOMIC_MOVE));
        assertFalse(Files.exists(nio.getPath("/copy-atomic.txt")));
    }

    @Test
    void copyDirectoryIsShallow() throws IOException {
        Path dir = nio.getPath("/tree");
        Files.createDirectory(dir);
        Files.write(dir.resolve("a.txt"), "a".getBytes(StandardCharsets.UTF_8));
        Files.createDirectory(dir.resolve("sub"));

        Path copy = nio.getPath("/tree-copy");
        Files.copy(dir, copy);
        assertTrue(Files.isDirectory(copy));
        assertFalse(Files.exists(copy.resolve("a.txt")));
        assertFalse(Files.exists(copy.resolve("sub")));
    }

    @Test
    void copyOntoItselfKeepsFile() throws IOException {
        Path f = nio.getPath("/self.txt");
        Files.write(f, "keep".getBytes(StandardCharsets.UTF_8));
        Files.copy(f, f, StandardCopyOption.REPLACE_EXISTING);
        assertEquals("keep", new String(Files.readAllBytes(f), StandardCharsets.UTF_8));
    }

    @Test
    void copyReplaceNonEmptyDirectoryFails() throws IOException {
        Path src = nio.getPath("/rsrc.txt");
        Files.write(src, "x".getBytes(StandardCharsets.UTF_8));
        Path dir = nio.getPath("/rdir");
        Files.createDirectory(dir);
        Files.write(dir.resolve("c.txt"), "c".getBytes(StandardCharsets.UTF_8));
        assertThrows(java.nio.file.DirectoryNotEmptyException.class,
                () -> Files.copy(src, dir, StandardCopyOption.REPLACE_EXISTING));
        assertTrue(Files.exists(dir.resolve("c.txt")));
    }

    @Test
    void copyReplaceKeepsTargetWhenSourceIsCorrupt() throws IOException {
        Path target = nio.getPath("/copy-safe-dst.txt");
        Files.write(target, "TARGET-DATA".getBytes(StandardCharsets.UTF_8));

        Set<String> before = cipherFileNames();
        Path source = nio.getPath("/copy-safe-src.txt");
        Files.write(source, "SOURCE-DATA".getBytes(StandardCharsets.UTF_8));
        Set<String> after = cipherFileNames();
        after.removeAll(before);
        assertEquals(1, after.size());
        Path sourceCipher = cipherDir.resolve(after.iterator().next());

        // Corrupt the source ciphertext (flip the last byte, the GCM tag) so
        // reading it fails authentication during the copy.
        byte[] bytes = Files.readAllBytes(sourceCipher);
        bytes[bytes.length - 1] ^= 0x01;
        Files.write(sourceCipher, bytes);

        assertThrows(IOException.class,
                () -> Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING));

        // The pre-existing target must survive the failed copy.
        assertEquals("TARGET-DATA",
                new String(Files.readAllBytes(target), StandardCharsets.UTF_8));
        assertNoScratchFiles();
    }

    @Test
    void copyOntoNewTargetLeavesNoPartialFileWhenSourceIsCorrupt() throws IOException {
        Set<String> before = cipherFileNames();
        Path source = nio.getPath("/copy-new-src.txt");
        Files.write(source, "SOURCE-DATA".getBytes(StandardCharsets.UTF_8));
        Set<String> after = cipherFileNames();
        after.removeAll(before);
        assertEquals(1, after.size());
        Path sourceCipher = cipherDir.resolve(after.iterator().next());

        // Corrupt the source ciphertext so reading it fails mid-copy.
        byte[] bytes = Files.readAllBytes(sourceCipher);
        bytes[bytes.length - 1] ^= 0x01;
        Files.write(sourceCipher, bytes);

        Path target = nio.getPath("/copy-new-dst.txt");
        assertThrows(IOException.class, () -> Files.copy(source, target));

        // A failed copy onto a previously non-existing target must leave no
        // partial or scratch file behind.
        assertFalse(Files.exists(target),
                "a failed copy must not leave a partial target");
        assertNoScratchFiles();
    }

    private static Set<String> cipherFileNames() throws IOException {
        Set<String> names = new HashSet<>();
        try (java.util.stream.Stream<Path> entries = Files.list(cipherDir)) {
            for (Path p : (Iterable<Path>) entries::iterator) {
                if (Files.isRegularFile(p)) {
                    names.add(p.getFileName().toString());
                }
            }
        }
        return names;
    }

    private static void assertNoScratchFiles() throws IOException {
        try (java.util.stream.Stream<Path> entries = Files.list(cipherDir)) {
            for (Path p : (Iterable<Path>) entries::iterator) {
                assertFalse(p.getFileName().toString().contains(".gocryptfs-copy"),
                        "leftover copy scratch file in " + cipherDir);
            }
        }
    }

    @Test
    void walkBasedTreeCopy() throws IOException {
        Path dir = nio.getPath("/wtree");
        Files.createDirectory(dir);
        Files.write(dir.resolve("a.txt"), "a".getBytes(StandardCharsets.UTF_8));
        Files.createDirectory(dir.resolve("sub"));
        Files.write(dir.resolve("sub").resolve("b.txt"), "b".getBytes(StandardCharsets.UTF_8));
        Path dst = nio.getPath("/wtree-copy");
        try (java.util.stream.Stream<Path> w = Files.walk(dir)) {
            for (Path p : (Iterable<Path>) w::iterator) {
                Files.copy(p, dst.resolve(dir.relativize(p).toString()));
            }
        }
        assertEquals("b", new String(Files.readAllBytes(
                dst.resolve("sub").resolve("b.txt")), StandardCharsets.UTF_8));
    }

    @Test
    void moveReplaceExisting() throws IOException {
        Path a = nio.getPath("/mv-a.txt");
        Path b = nio.getPath("/mv-b.txt");
        Files.write(a, "A".getBytes(StandardCharsets.UTF_8));
        Files.write(b, "B".getBytes(StandardCharsets.UTF_8));
        assertThrows(java.nio.file.FileAlreadyExistsException.class, () -> Files.move(a, b));
        Files.move(a, b, StandardCopyOption.REPLACE_EXISTING);
        assertFalse(Files.exists(a));
        assertEquals("A", new String(Files.readAllBytes(b), StandardCharsets.UTF_8));
    }

    @Test
    void moveDirectoryIntoOwnSubtreeFails() throws IOException {
        Path dir = nio.getPath("/mvself");
        Files.createDirectory(dir);
        Files.createDirectory(dir.resolve("in"));
        assertThrows(IOException.class, () -> Files.move(dir, dir.resolve("in").resolve("x")));
        assertTrue(Files.isDirectory(dir.resolve("in")));
    }

    @Test
    void mutatingOperationsResolveDotDotAfterSymbolicLink() throws IOException {
        Files.createDirectories(nio.getPath("/a5/deep/dir"));
        Path file = nio.getPath("/a5/deep/file");
        Files.write(file, "deep".getBytes(StandardCharsets.UTF_8));
        Path lexical = nio.getPath("/a5/file");
        Files.write(lexical, "lexical".getBytes(StandardCharsets.UTF_8));
        Files.createSymbolicLink(nio.getPath("/a5/deepLink"), nio.getPath("/a5/deep/dir"));

        Files.createDirectory(nio.getPath("/a5/deepLink/../created"));
        assertTrue(Files.isDirectory(nio.getPath("/a5/deep/created")));
        assertFalse(Files.exists(nio.getPath("/a5/created")));

        Files.createSymbolicLink(nio.getPath("/a5/deepLink/../newlink"), file);
        assertTrue(Files.isSymbolicLink(nio.getPath("/a5/deep/newlink")));
        assertFalse(Files.exists(nio.getPath("/a5/newlink"), LinkOption.NOFOLLOW_LINKS));
        assertEquals(file, Files.readSymbolicLink(nio.getPath("/a5/deepLink/../newlink")));

        Files.copy(lexical, nio.getPath("/a5/deepLink/../copied"));
        assertTrue(Files.exists(nio.getPath("/a5/deep/copied")));
        assertFalse(Files.exists(nio.getPath("/a5/copied")));

        Files.delete(nio.getPath("/a5/deepLink/../file"));
        assertFalse(Files.exists(file));
        assertTrue(Files.exists(lexical));

        Files.write(file, "moved".getBytes(StandardCharsets.UTF_8));
        Files.move(nio.getPath("/a5/deepLink/../file"),
                nio.getPath("/a5/deepLink/../moved"));
        assertFalse(Files.exists(file));
        assertEquals("moved", new String(
                Files.readAllBytes(nio.getPath("/a5/deep/moved")), StandardCharsets.UTF_8));
        assertFalse(Files.exists(nio.getPath("/a5/moved")));
    }

    @Test
    void mutatingOperationsFollowDirectorySymbolicLinks() throws IOException {
        Files.createDirectories(nio.getPath("/a5sym/deep/dir"));
        Files.createSymbolicLink(nio.getPath("/a5sym/deepLink"),
                nio.getPath("/a5sym/deep/dir"));

        Files.createDirectory(nio.getPath("/a5sym/deepLink/child"));
        assertTrue(Files.isDirectory(nio.getPath("/a5sym/deep/dir/child")));

        Files.createSymbolicLink(nio.getPath("/a5sym/deepLink/link2"),
                nio.getPath("/a5sym/deep/dir/child"));
        assertEquals(nio.getPath("/a5sym/deep/dir/child"),
                Files.readSymbolicLink(nio.getPath("/a5sym/deepLink/link2")));

        Files.write(nio.getPath("/a5sym/deepLink/file"),
                "x".getBytes(StandardCharsets.UTF_8));
        Files.move(nio.getPath("/a5sym/deepLink/file"),
                nio.getPath("/a5sym/deepLink/moved"));
        assertTrue(Files.exists(nio.getPath("/a5sym/deep/dir/moved")));
        assertFalse(Files.exists(nio.getPath("/a5sym/deep/dir/file")));
    }

    @Test
    void copyFileAttributes() throws IOException {
        Path source = nio.getPath("/attr-src.txt");
        Files.write(source, "data".getBytes(StandardCharsets.UTF_8));
        FileTime time = FileTime.fromMillis(System.currentTimeMillis() - 90_000);
        Files.setLastModifiedTime(source, time);

        Path plain = nio.getPath("/attr-plain.txt");
        Files.copy(source, plain);
        assertNotEquals(time.toMillis(), Files.getLastModifiedTime(plain).toMillis());

        Path copied = nio.getPath("/attr-copied.txt");
        Files.copy(source, copied, StandardCopyOption.COPY_ATTRIBUTES);
        assertEquals(time.toMillis(), Files.getLastModifiedTime(copied).toMillis());

        assumeTrue(posixSupported());
        Set<PosixFilePermission> permissions = PosixFilePermissions.fromString("rw-r-----");
        Files.setPosixFilePermissions(source, permissions);
        Path permissionCopy = nio.getPath("/attr-permission-copy.txt");
        Files.copy(source, permissionCopy, StandardCopyOption.COPY_ATTRIBUTES);
        assertEquals(permissions, Files.getPosixFilePermissions(permissionCopy));
    }

    @Test
    void copyDirectoryAttributes() throws IOException {
        Path dir = nio.getPath("/attr-tree");
        Files.createDirectory(dir);
        Files.write(dir.resolve("f.txt"), "f".getBytes(StandardCharsets.UTF_8));
        FileTime time = FileTime.fromMillis(System.currentTimeMillis() - 90_000);
        Files.setLastModifiedTime(dir, time);

        Path copy = nio.getPath("/attr-tree-copy");
        Files.copy(dir, copy, StandardCopyOption.COPY_ATTRIBUTES);
        assertTrue(Files.isDirectory(copy));
        assertEquals(time.toMillis(), Files.getLastModifiedTime(copy).toMillis());
    }

    @Test
    void createAndReadSymbolicLink() throws IOException {
        Path target = nio.getPath("/file.txt");
        Path link = nio.getPath("/created-link");
        Files.createSymbolicLink(link, target);

        assertTrue(Files.isSymbolicLink(link));
        assertEquals(target, Files.readSymbolicLink(link));
        assertEquals(target, link.toRealPath());
    }

    @Test
    void readSymbolicLinkOfCoreCreatedLink() throws IOException {
        Path target = Files.readSymbolicLink(nio.getPath("/link"));
        assertEquals(nio.getPath("/file.txt"), target);
        assertEquals("/file.txt", target.toString());
    }

    @Test
    void createRelativeSymbolicLink() throws IOException {
        Path link = nio.getPath("/relative-link");
        Files.createSymbolicLink(link, nio.getPath("file.txt"));

        Path target = Files.readSymbolicLink(link);
        assertFalse(target.isAbsolute());
        assertEquals("file.txt", target.toString());
        assertEquals(nio.getPath("/file.txt"), link.toRealPath());
    }

    @Test
    void createDanglingSymbolicLink() throws IOException {
        Path target = nio.getPath("/does-not-exist");
        Path link = nio.getPath("/dangling-link");
        Files.createSymbolicLink(link, target);

        assertTrue(Files.isSymbolicLink(link));
        assertEquals(target, Files.readSymbolicLink(link));
    }

    @Test
    void createSymbolicLinkOnExistingPathFails() {
        assertThrows(FileAlreadyExistsException.class,
                () -> Files.createSymbolicLink(nio.getPath("/file.txt"), nio.getPath("/other")));
    }

    @Test
    void readSymbolicLinkOnRegularFileFails() {
        assertThrows(NotLinkException.class,
                () -> Files.readSymbolicLink(nio.getPath("/file.txt")));
    }

    @Test
    void readSymbolicLinkOnMissingPathFails() {
        assertThrows(NoSuchFileException.class,
                () -> Files.readSymbolicLink(nio.getPath("/missing-link")));
    }

    @Test
    void createNewMissingAndAppend() throws IOException {
        Path duplicate = nio.getPath("/duplicate.txt");
        Files.createFile(duplicate);
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(duplicate));

        assertThrows(NoSuchFileException.class, () -> Files.newByteChannel(
                nio.getPath("/missing.txt"), EnumSet.of(StandardOpenOption.READ)));

        Path append = nio.getPath("/append.txt");
        Files.write(append, "a".getBytes(StandardCharsets.UTF_8),
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        Files.write(append, "b".getBytes(StandardCharsets.UTF_8), StandardOpenOption.APPEND);
        assertEquals("ab", new String(Files.readAllBytes(append), StandardCharsets.UTF_8));
    }

    @Test
    void copySymbolicLink() throws IOException {
        Path followed = nio.getPath("/link-followed-copy");
        Files.copy(nio.getPath("/link"), followed);
        assertFalse(Files.isSymbolicLink(followed));
        assertTrue(Files.isRegularFile(followed));
        assertEquals("abc", new String(
                Files.readAllBytes(followed), StandardCharsets.UTF_8));

        Path copy = nio.getPath("/link-copy");
        Files.copy(nio.getPath("/link"), copy, LinkOption.NOFOLLOW_LINKS);
        assertTrue(Files.isSymbolicLink(copy));
        assertEquals(nio.getPath("/file.txt"), Files.readSymbolicLink(copy));
        assertEquals("/file.txt", copy.toRealPath().toString());
    }

    @Test
    void copySymbolicLinkAttributes() throws IOException {
        Path link = nio.getPath("/attr-link");
        Files.createSymbolicLink(link, nio.getPath("/file.txt"));
        FileTime time = FileTime.fromMillis(System.currentTimeMillis() - 120_000);
        boolean timesSettable = setSymlinkTimes(link, time);

        Path copied = nio.getPath("/attr-link-copy");
        Files.copy(link, copied, LinkOption.NOFOLLOW_LINKS, StandardCopyOption.COPY_ATTRIBUTES);
        assertTrue(Files.isSymbolicLink(copied));
        assertEquals(nio.getPath("/file.txt"), Files.readSymbolicLink(copied));

        if (timesSettable) {
            assertEquals(time.toMillis(),
                    Files.getLastModifiedTime(copied, LinkOption.NOFOLLOW_LINKS).toMillis());

            Path plain = nio.getPath("/attr-link-plain");
            Files.copy(link, plain, LinkOption.NOFOLLOW_LINKS);
            assertNotEquals(time.toMillis(),
                    Files.getLastModifiedTime(plain, LinkOption.NOFOLLOW_LINKS).toMillis());
        }
    }

    /**
     * Sets the timestamps of a symbolic link, returning whether the platform
     * supports it. JDK 11 on Linux, for example, cannot and throws instead.
     */
    private static boolean setSymlinkTimes(Path link, FileTime time) {
        try {
            Files.getFileAttributeView(link, BasicFileAttributeView.class,
                            LinkOption.NOFOLLOW_LINKS)
                    .setTimes(time, time, time);
            return true;
        } catch (IOException | UnsupportedOperationException e) {
            return false;
        }
    }

    @Test
    void moveSymbolicLink() throws IOException {
        Path link = nio.getPath("/move-link");
        Files.createSymbolicLink(link, nio.getPath("/file.txt"));

        Path moved = nio.getPath("/move-link-moved");
        Files.move(link, moved);

        assertFalse(Files.exists(link, LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isSymbolicLink(moved));
        assertEquals(nio.getPath("/file.txt"), Files.readSymbolicLink(moved));
    }

    @Test
    void moveDirectoryRecursively() throws IOException {
        Path src = nio.getPath("/move-src");
        Files.createDirectory(src);
        Files.write(src.resolve("f.txt"), "f".getBytes(StandardCharsets.UTF_8));

        Path moved = nio.getPath("/move-dst");
        Files.move(src, moved);
        assertFalse(Files.exists(src));
        assertEquals("f", new String(
                Files.readAllBytes(moved.resolve("f.txt")), StandardCharsets.UTF_8));
    }

    @Test
    void moveSamePathIsNoOp() throws IOException {
        Path file = nio.getPath("/file.txt");
        Files.move(file, file);
        assertTrue(Files.exists(file));
    }

    @Test
    void fileKeyAttribute() throws IOException {
        Map<String, Object> attrs = Files.readAttributes(nio.getPath("/file.txt"), "fileKey");
        assertTrue(attrs.containsKey("fileKey"));
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (path == null || !Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            try (java.util.stream.Stream<Path> children = Files.list(path)) {
                for (Path child : children.collect(java.util.stream.Collectors.toList())) {
                    deleteRecursively(child);
                }
            }
        }
        Files.deleteIfExists(path);
    }
}
