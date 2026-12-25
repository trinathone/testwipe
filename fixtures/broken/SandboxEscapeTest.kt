import java.io.File
import java.nio.file.Files

class SandboxEscapeTest {
    fun testSandboxEscape() {
        val root = File(System.getProperty("user.dir"), "sandbox")
        root.mkdirs()
        val link = File(root, "escape").toPath()
        Files.createSymbolicLink(link, File("/Users").toPath())
        cleanup(root)
    }

    fun cleanup(root: File) {
        root.deleteRecursively()
    }
}
