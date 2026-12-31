/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.obscure

import java.io.File
import java.io.IOException
import java.security.SecureRandom

/**
 * Obscured identities, in the format of the `pass-secrets` command.
 *
 * An identity is a directory with a `.gpg-id`. When that file has a `# obscure` line, entries get
 * random file names and the real name lives inside each encrypted entry, in a `service:` line.
 * There is no inheritance: only the nearest `.gpg-id` counts. Decrypted names are kept in memory.
 */
object ObscureStore {

  const val MARKER = "# obscure"
  private const val GPG_ID = ".gpg-id"
  private const val SERVICE_PREFIX = "service:"
  private const val CONSONANTS = "bcdfglmnprstvz"
  private const val VOWELS = "aeiou"
  private const val CODENAME_LENGTH = 5
  private const val CODENAME_ATTEMPTS = 50

  private data class Version(val lastModified: Long, val length: Long)

  /** [label] is empty for an entry without a `service:` line. */
  private data class Known(val version: Version, val label: String)

  private val random = SecureRandom()
  private val lock = Any()
  private val names = mutableMapOf<String, Known>()
  private val gates = mutableMapOf<String, String>()

  data class WritePlan(
    val source: File?,
    val destination: File,
    /** Name shown to the user. */
    val logicalName: String,
    val obscured: Boolean,
    /** Value of the `service:` line, or null to leave the content as it is. */
    val label: String?,
  )

  class MoveRefusedException(val reason: Reason) : IOException("Move refused: $reason") {
    enum class Reason {
      CROSSES_IDENTITY,
      OBSCURED_IDENTITY_MARKER,
    }
  }

  fun identityFor(directory: File, repositoryRoot: File): File? {
    val root = repositoryRoot.canonicalFile
    var current: File? = directory.canonicalFile
    while (current != null && current.toPath().startsWith(root.toPath())) {
      if (File(current, GPG_ID).isFile) return current
      current = current.parentFile
    }
    return null
  }

  private fun isObscuredIdentity(identity: File): Boolean {
    val gpgId = File(identity, GPG_ID)
    return gpgId.isFile && gpgId.useLines { lines -> lines.any { it.trimEnd() == MARKER } }
  }

  fun isObscured(directory: File, repositoryRoot: File): Boolean =
    identityFor(directory, repositoryRoot)?.let(::isObscuredIdentity) == true

  /** Writes [recipient] to [gpgId], keeping the obscure marker if the file already had it. */
  fun writeGpgId(gpgId: File, recipient: String) {
    val obscured = gpgId.parentFile?.let(::isObscuredIdentity) == true
    gpgId.writeText(recipient + "\n" + if (obscured) "$MARKER\n" else "")
  }

  /** The `service:` value of a decrypted entry. The first line is the password and is skipped. */
  fun serviceOf(content: CharArray): String? {
    for ((start, end) in lines(content).drop(1)) {
      if (!isServiceLine(content, start, end)) continue
      val value =
        String(content, start + SERVICE_PREFIX.length, end - start - SERVICE_PREFIX.length)
      return value.filterNot { it.isISOControl() }.trim().ifEmpty { null }
    }
    return null
  }

  /**
   * Resolves every obscured entry to its original name before disabling obscuring.
   *
   * This is deliberately all-or-nothing: if even one entry has no usable service metadata, no
   * partial result is returned and callers must abort the migration before changing any files.
   */
  fun serviceNamesForDeobscuring(entries: Map<File, CharArray>): Map<File, String> {
    val resolved = linkedMapOf<File, String>()
    val missing = mutableListOf<File>()
    entries.forEach { (file, content) ->
      val service = serviceOf(content)
      if (service == null) {
        missing += file
      } else {
        resolved[file] = service
      }
    }
    if (missing.isNotEmpty()) {
      val names = missing.joinToString { it.name }
      throw IOException(
        "Cannot disable obscuring: missing service metadata in " +
          missing.size +
          " entr" + (if (missing.size == 1) "y" else "ies") + ": " + names
      )
    }
    return resolved
  }

  /**
   * Rejects activation when a conventional entry already uses the reserved `service:` field.
   *
   * Activation needs this field to store the original relative path. Silently replacing an
   * existing value would destroy user data, while keeping it would make the entry undiscoverable.
   */
  fun requireNoExistingServiceMetadata(entries: Map<File, CharArray>) {
    val conflicts = entries.filterValues { serviceOf(it) != null }.keys
    if (conflicts.isNotEmpty()) {
      val names = conflicts.joinToString { it.name }
      throw IOException(
        "Cannot enable obscuring: existing service metadata must be resolved in " +
          conflicts.size +
          " entr" + (if (conflicts.size == 1) "y" else "ies") + ": " + names
      )
    }
  }

  /** Puts `service: [label]` right below the password line, replacing any other. */
  fun withService(content: CharArray, label: String): CharArray {
    val ranges = lines(content)
    val first = ranges.firstOrNull() ?: (0 to 0)
    val rest = ranges.drop(1).filterNot { (start, end) -> isServiceLine(content, start, end) }
    val header = "\n$SERVICE_PREFIX $label\n".toCharArray()
    return join(content, listOf(first), header, rest)
  }

  /** Removes every `service:` line from the extra content shown in the editor. */
  fun withoutService(extra: CharArray): CharArray {
    val kept = lines(extra).filterNot { (start, end) -> isServiceLine(extra, start, end) }
    return join(extra, emptyList(), CharArray(0), kept)
  }

  private fun lines(content: CharArray): List<Pair<Int, Int>> {
    val result = mutableListOf<Pair<Int, Int>>()
    var start = 0
    for (index in content.indices) {
      if (content[index] == '\n') {
        result += start to index
        start = index + 1
      }
    }
    if (start < content.size) result += start to content.size
    return result
  }

  private fun isServiceLine(content: CharArray, start: Int, end: Int): Boolean =
    end - start >= SERVICE_PREFIX.length &&
      SERVICE_PREFIX.indices.all { content[start + it] == SERVICE_PREFIX[it] }

  // Built directly into a CharArray so that no String or builder keeps a copy of the secrets.
  private fun join(
    content: CharArray,
    head: List<Pair<Int, Int>>,
    header: CharArray,
    tail: List<Pair<Int, Int>>,
  ): CharArray {
    val size =
      head.sumOf { it.second - it.first } + header.size + tail.sumOf { it.second - it.first + 1 }
    val result = CharArray(size)
    var offset = 0
    head.forEach { (start, end) ->
      content.copyInto(result, offset, start, end)
      offset += end - start
    }
    header.copyInto(result, offset)
    offset += header.size
    tail.forEach { (start, end) ->
      content.copyInto(result, offset, start, end)
      offset += end - start
      result[offset++] = '\n'
    }
    return result
  }

  /** The decrypted name of [file], if it is known and the file did not change since. */
  fun name(file: File, repositoryRoot: File): String? {
    val directory = file.parentFile ?: return null
    if (!isObscured(directory, repositoryRoot)) return null
    synchronized(lock) {
      val known = names[file.canonicalPath] ?: return null
      return known.label.takeIf { known.version == versionOf(file) && it.isNotEmpty() }
    }
  }

  /** Records the name found in the decrypted [content] of [file]. */
  fun remember(file: File, content: CharArray, repositoryRoot: File) {
    val directory = file.parentFile ?: return
    if (!isObscured(directory, repositoryRoot)) return
    val label = serviceOf(content).orEmpty()
    synchronized(lock) { names[file.canonicalPath] = Known(versionOf(file), label) }
  }

  /** Entries of the identity owning [directory] whose names are still unknown. */
  fun pending(directory: File, repositoryRoot: File): List<File> {
    val identity = identityFor(directory, repositoryRoot) ?: return emptyList()
    if (!isObscuredIdentity(identity)) return emptyList()
    val entries = entries(identity)
    synchronized(lock) {
      return entries.filter { names[it.canonicalPath]?.version != versionOf(it) }
    }
  }

  /**
   * Returns an entry to start an unlock with, at most once for the same set of unknown entries, so
   * that cancelling the prompt does not bring it up again.
   */
  fun claimForDirectory(directory: File, repositoryRoot: File): File? {
    val pending = pending(directory, repositoryRoot)
    val first = pending.firstOrNull() ?: return null
    val identity = identityFor(directory, repositoryRoot) ?: return null
    synchronized(lock) {
      val signature = signatureOf(pending)
      if (gates[identity.path] == signature) return null
      gates[identity.path] = signature
    }
    return first
  }

  /** Stops prompting for the entries that are still unknown. */
  fun skip(directory: File, repositoryRoot: File) {
    val identity = identityFor(directory, repositoryRoot) ?: return
    val pending = pending(directory, repositoryRoot)
    synchronized(lock) { gates[identity.path] = signatureOf(pending) }
  }

  /** Forgets every decrypted name, e.g. when the screen locks. */
  fun clear() {
    synchronized(lock) {
      names.clear()
      gates.clear()
    }
  }

  fun generateCodename(directory: File): String {
    repeat(CODENAME_ATTEMPTS) {
      val name =
        String(
            CharArray(CODENAME_LENGTH) { index ->
              val alphabet = if (index % 2 == 0) CONSONANTS else VOWELS
              alphabet[random.nextInt(alphabet.length)]
            }
          )
          .replaceFirstChar { it.uppercaseChar() }
      if (!File(directory, name).exists() && !File(directory, "$name.gpg").exists()) return name
    }
    throw IOException("Could not find a free codename in $directory")
  }

  /**
   * Decides where an entry goes. [source] is the file being edited, if any, and [requestedName] is
   * the name typed by the user. In an obscured identity that name becomes the `service:` line.
   */
  fun planWrite(
    source: File?,
    directory: File,
    requestedName: String,
    repositoryRoot: File,
  ): WritePlan {
    require(requestedName.isNotBlank()) { "Password name must not be blank" }
    val obscured = isObscured(directory, repositoryRoot)
    val sourceDirectory = source?.parentFile
    val label: String?
    val physicalName: String
    val logicalName: String
    if (obscured) {
      val sameIdentity =
        sourceDirectory != null &&
          identityFor(sourceDirectory, repositoryRoot) == identityFor(directory, repositoryRoot)
      val keep =
        source != null &&
          sameIdentity &&
          (sourceDirectory?.canonicalFile == directory.canonicalFile ||
            !File(directory, source.name).exists())
      physicalName =
        if (keep) requireNotNull(source).nameWithoutExtension else generateCodename(directory)
      // Saving an unnamed entry without renaming it must not invent a name for it.
      val unchangedCodename =
        source != null &&
          requestedName == source.nameWithoutExtension &&
          isObscured(requireNotNull(sourceDirectory), repositoryRoot)
      label = requestedName.takeUnless { unchangedCodename }
      logicalName = label ?: physicalName
    } else {
      require('/' !in requestedName && '\\' !in requestedName) {
        "A pass file name cannot contain path separators"
      }
      physicalName = requestedName
      logicalName = requestedName
      label = null
    }
    val destination = File(directory, "$physicalName.gpg")
    if (destination.exists() && destination.canonicalFile != source?.canonicalFile) {
      throw IOException("Password destination already exists: $destination")
    }
    return WritePlan(source, destination, logicalName, obscured, label)
  }

  /** Writes the ciphertext through a temporary file and removes the old entry after a move. */
  fun commitWrite(plan: WritePlan, ciphertext: ByteArray) {
    val destination = plan.destination
    val temporary = File.createTempFile(".aps-", ".tmp", destination.parentFile)
    try {
      temporary.writeBytes(ciphertext)
      if (!temporary.renameTo(destination)) throw IOException("Could not write $destination")
    } finally {
      temporary.delete()
    }
    val source = plan.source ?: return
    if (source.canonicalFile == destination.canonicalFile || !source.exists()) return
    if (!source.delete()) {
      destination.delete()
      throw IOException("Could not remove the old password: $source")
    }
  }

  /** Moving encrypted files to another `.gpg-id` needs re-encryption, so a plain move refuses. */
  fun checkMove(source: File, destination: File, repositoryRoot: File) {
    if (isObscuredMarker(source)) {
      throw MoveRefusedException(MoveRefusedException.Reason.OBSCURED_IDENTITY_MARKER)
    }
    // A directory with its own .gpg-id keeps its identity wherever it goes.
    if (source.isDirectory && File(source, GPG_ID).isFile) return
    if (source.isDirectory && entries(source).isEmpty()) return
    if (source.isFile && !isEntry(source)) return
    val from = if (source.isDirectory) source else source.parentFile ?: return
    val to = destination.parentFile ?: return
    if (identityFor(from, repositoryRoot) != identityFor(to, repositoryRoot)) {
      throw MoveRefusedException(MoveRefusedException.Reason.CROSSES_IDENTITY)
    }
  }

  /** The `.gpg-id` of an obscured identity with entries cannot be removed on its own. */
  fun isObscuredMarker(file: File): Boolean {
    val identity = file.parentFile ?: return false
    return file.name == GPG_ID && isObscuredIdentity(identity) && entries(identity).isNotEmpty()
  }

  private fun entries(identity: File): List<File> =
    identity
      .walkTopDown()
      .onEnter { it == identity || (!it.name.startsWith(".") && !File(it, GPG_ID).isFile) }
      .filter(::isEntry)
      .sortedBy { it.path }
      .toList()

  private fun isEntry(file: File) =
    file.isFile && file.extension == "gpg" && !file.name.startsWith(".")

  private fun versionOf(file: File) = Version(file.lastModified(), file.length())

  private fun signatureOf(files: List<File>) =
    files.joinToString("|") { "${it.path}:${it.lastModified()}:${it.length()}" }
}
