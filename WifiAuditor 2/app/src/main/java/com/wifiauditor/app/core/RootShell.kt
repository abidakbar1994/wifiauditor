package com.wifiauditor.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.DataOutputStream
import java.io.File
import java.io.InputStreamReader

/**
 * Thin wrapper around the `su` binary.
 *
 * Two modes:
 *  - [exec]        : run a short command, wait, return all output.
 *  - [stream]      : run a long-running command (airodump-ng, aireplay-ng),
 *                    delivering each stdout/stderr line to a callback until
 *                    the process is killed via the returned [Running] handle.
 *
 * Nothing here assumes a particular root manager — it just launches `su -c`,
 * which Magisk / KernelSU / APatch all provide.
 */
object RootShell {

    data class Result(val exitCode: Int, val stdout: String, val stderr: String) {
        val ok: Boolean get() = exitCode == 0
    }

    /** Handle for a streaming command so the caller can stop it. */
    class Running(private val process: Process, private val pidFile: File?) {
        @Volatile var finished = false
            private set

        fun stop() {
            try {
                // Kill the whole process group we spawned, then the su wrapper.
                pidFile?.let { f ->
                    if (f.exists()) {
                        val pid = f.readText().trim()
                        if (pid.isNotEmpty()) {
                            exec("kill -TERM -$pid 2>/dev/null; kill -TERM $pid 2>/dev/null")
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                process.destroy()
                finished = true
            }
        }

        fun waitFor(): Int = try {
            process.waitFor()
        } catch (_: Exception) {
            -1
        }
    }

    /** Is a root shell actually available and granted? */
    suspend fun isRootAvailable(): Boolean = withContext(Dispatchers.IO) {
        exec("id -u").stdout.trim() == "0"
    }

    /** Run a command as root and block until it completes. */
    fun exec(command: String): Result {
        return try {
            val process = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(false)
                .start()
            val out = process.inputStream.bufferedReader().readText()
            val err = process.errorStream.bufferedReader().readText()
            val code = process.waitFor()
            Result(code, out, err)
        } catch (e: Exception) {
            Result(-1, "", e.message ?: "su failed — is the device rooted and access granted?")
        }
    }

    suspend fun execAsync(command: String): Result = withContext(Dispatchers.IO) { exec(command) }

    /**
     * Launch a long-running root command. Each line of combined output is
     * delivered to [onLine] on a background thread. The command is wrapped so
     * its own PID is written to [pidFile], letting [Running.stop] kill the
     * actual tool (not just the su wrapper, which often ignores SIGTERM).
     */
    fun stream(command: String, pidFile: File?, onLine: (String) -> Unit): Running {
        val wrapped = if (pidFile != null) {
            // `echo $$ > pid` records the subshell PID; exec replaces it with the tool.
            "echo \$\$ > ${pidFile.absolutePath}; exec $command 2>&1"
        } else {
            "$command 2>&1"
        }
        val process = ProcessBuilder("su", "-c", wrapped).start()
        val reader = BufferedReader(InputStreamReader(process.inputStream))
        Thread {
            try {
                reader.forEachLine { onLine(it) }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true }.start()
        return Running(process, pidFile)
    }

    /**
     * Push a byte stream to a root-owned path and chmod it. Used to drop the
     * bundled binaries out of the APK's private dir into an exec-friendly
     * location, and to copy them into place.
     */
    fun installFile(sourcePath: String, destPath: String, mode: String = "0755"): Result {
        return exec("cp -f '$sourcePath' '$destPath' && chmod $mode '$destPath'")
    }

    /** Write a small text payload to a root path (e.g. a generated config). */
    fun writeText(text: String, destPath: String): Result {
        return try {
            val process = ProcessBuilder("su", "-c", "cat > '$destPath'").start()
            DataOutputStream(process.outputStream).use { it.writeBytes(text) }
            val code = process.waitFor()
            Result(code, "", "")
        } catch (e: Exception) {
            Result(-1, "", e.message ?: "write failed")
        }
    }
}
