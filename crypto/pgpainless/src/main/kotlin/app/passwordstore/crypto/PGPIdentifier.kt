/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import java.util.Locale
import java.util.regex.Pattern

/** Supertype for valid identifiers of PGP keys. */
public sealed class PGPIdentifier {

  /** A [PGPIdentifier] that represents either a long key ID or a fingerprint. */
  public data class KeyId(val id: Long) : PGPIdentifier() {
    override fun toString(): String {
      return convertKeyIdToHex(id)
    }

    /** Convert a [Long] key ID to a formatted string. */
    private fun convertKeyIdToHex(keyId: Long): String {
      return convertKeyIdToHex32bit(keyId shr HEX_32_BIT_COUNT) + convertKeyIdToHex32bit(keyId)
    }

    /**
     * Converts [keyId] to an unsigned [Long] then uses [java.lang.Long.toHexString] to convert it
     * to a lowercase hex ID.
     */
    private fun convertKeyIdToHex32bit(keyId: Long): String {
      var hexString = java.lang.Long.toHexString(keyId and HEX_32_BITMASK).lowercase(Locale.ENGLISH)
      while (hexString.length < HEX_32_STRING_LENGTH) {
        hexString = "0$hexString"
      }
      return hexString
    }
  }

  /** A [PGPIdentifier] that represents a complete OpenPGP fingerprint. */
  public class Fingerprint(value: String) : PGPIdentifier() {
    public val value: String = value.lowercase(Locale.ENGLISH)

    init {
      require(this.value.matches("(?:[a-f0-9]{40}|[a-f0-9]{64})".toRegex())) {
        "Fingerprint must contain 40 or 64 hexadecimal characters"
      }
    }

    /** OpenPGP v4 uses the low 64 bits; v6 uses the high 64 bits as its key ID. */
    public fun keyId(): Long {
      val keyIdHex = if (value.length == 40) value.takeLast(16) else value.take(16)
      return keyIdHex.toULong(16).toLong()
    }

    override fun equals(other: Any?): Boolean = other is Fingerprint && value == other.value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String = value
  }

  /**
   * A [PGPIdentifier] that represents the textual name/email combination corresponding to a key.
   * Despite the [email] property in this class, the value is not guaranteed to be a valid email.
   */
  public data class UserId(val email: String) : PGPIdentifier() {
    override fun toString(): String {
      return email
    }
  }

  public companion object {
    private const val HEX_RADIX = 16
    private const val HEX_32_BIT_COUNT = 32
    private const val HEX_32_BITMASK = 0xffffffffL
    private const val HEX_32_STRING_LENGTH = 8

    /**
     * Attempts to parse an untyped String identifier into a concrete subtype of [PGPIdentifier].
     */
    @Suppress("ReturnCount")
    public fun fromString(identifier: String): PGPIdentifier? {
      if (identifier.isEmpty()) return null
      // Match long key IDs:
      // FF22334455667788 or 0xFF22334455667788
      val maybeLongKeyId =
        identifier.removePrefix("0x").trimEnd().takeIf { it.matches("[a-fA-F\\d]{16}".toRegex()) }
      if (maybeLongKeyId != null) {
        val keyId = maybeLongKeyId.toULong(HEX_RADIX)
        return KeyId(keyId.toLong())
      }

      // Preserve complete v4 (160-bit) and v6 (256-bit) fingerprints. Never silently
      // truncate a fingerprint into a 64-bit key ID.
      val maybeFingerprint =
        identifier.removePrefix("0x").trimEnd().takeIf {
          it.matches("(?:[a-fA-F\\d]{40}|[a-fA-F\\d]{64})".toRegex())
        }
      if (maybeFingerprint != null) return Fingerprint(maybeFingerprint)

      // Match User ID: email (preferred) or name
      return splitUserId(identifier)?.let { UserId(it) }
    }

    private object UserIdRegex {
      val PATTERN: Pattern = Pattern.compile("^(.*?)(?: \\((.*)\\))?(?: <(.*)>)?$")
      const val NAME = 1
      const val EMAIL = 3
    }

    private object EmailRegex {
      val PATTERN: Pattern = Pattern.compile("^<?\"?([^<>\"]*@[^<>\"]*[.]?[^<>\"]*)\"?>?$")
      const val EMAIL = 1
    }

    /**
     * Takes 'Name (Comment) <Email>' in any of its permutations and attempts to extract Email from
     * it. If Email is not present, return Name.
     */
    @Suppress("NestedBlockDepth")
    public fun splitUserId(userId: String): String? {
      if (userId.isNotEmpty()) {
        val matcher = UserIdRegex.PATTERN.matcher(userId)
        if (matcher.matches()) {
          var name =
            if (matcher.group(UserIdRegex.NAME)?.isEmpty() == true) null
            else matcher.group(UserIdRegex.NAME)
          var email = matcher.group(UserIdRegex.EMAIL)
          if (email != null && name != null) {
            val emailMatcher = EmailRegex.PATTERN.matcher(name)
            if (emailMatcher.matches() && email == emailMatcher.group(EmailRegex.EMAIL)) {
              email = emailMatcher.group(EmailRegex.EMAIL)
              name = null
            }
          }
          if (email == null && name != null) {
            val emailMatcher = EmailRegex.PATTERN.matcher(name)
            if (emailMatcher.matches()) {
              email = emailMatcher.group(EmailRegex.EMAIL)
            }
          }
          return email
            ?: name?.let { if (it.firstOrNull() == '*' && it.length > 1) it.substring(1) else it }
        }
      }
      return null
    }
  }
}
