package de.sfuhrm.gocryptfs4j.nio;

import de.sfuhrm.gocryptfs4j.core.GocryptFs;
import de.sfuhrm.gocryptfs4j.store.local.PathCipherStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.ClosedFileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests that operations on a closed NIO filesystem fail with
 * {@link ClosedFileSystemException} as required by {@link java.nio.file.FileSystem}.
 */
class GocryptFsClosedFileSystemTest {

    @TempDir
    Path tmp;

    @Test
    void operationsAfterCloseThrowClosedFileSystemException() throws IOException {
        Path cipherDir = tmp.resolve("vault");
        Files.createDirectory(cipherDir);
        try (GocryptFs ignored = GocryptFs.create(new PathCipherStore(cipherDir), "pw".toCharArray())) {
            // initialize the cipher directory
        }
        GocryptFsFileSystem fs = (GocryptFsFileSystem) new GocryptFsProvider()
                .newFileSystem(cipherDir, "pw".toCharArray());
        Path root = fs.getPath("/");
        Path file = fs.getPath("/file.txt");
        Files.write(file, "x".getBytes("UTF-8"));
        fs.close();

        assertThrows(ClosedFileSystemException.class,
                () -> Files.write(file, "y".getBytes("UTF-8")));
        assertThrows(ClosedFileSystemException.class, () -> Files.readAllBytes(file));
        assertThrows(ClosedFileSystemException.class,
                () -> Files.readAttributes(file, BasicFileAttributes.class));
        assertThrows(ClosedFileSystemException.class, () -> Files.newDirectoryStream(root));
        assertThrows(ClosedFileSystemException.class, () -> Files.delete(file));
        assertThrows(ClosedFileSystemException.class, () -> Files.exists(file));
        assertThrows(ClosedFileSystemException.class, fs::newWatchService);
    }
}
