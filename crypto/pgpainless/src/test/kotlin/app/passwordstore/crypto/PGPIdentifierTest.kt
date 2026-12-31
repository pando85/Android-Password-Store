/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PGPIdentifierTest {

  @Test
  fun parseHexKeyIdWithout0xPrefix() {
    val identifier = PGPIdentifier.fromString("79E8208280490C77")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.KeyId }
  }

  @Test
  fun parseHexKeyId() {
    val identifier = PGPIdentifier.fromString("0x79E8208280490C77")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.KeyId }
  }

  @Test
  fun parseV4FingerprintWithoutTruncatingToKeyId() {
    val value = "0123456789abcdef0123456789abcdef01234567"
    val identifier = PGPIdentifier.fromString(value)
    assertIs<PGPIdentifier.Fingerprint>(identifier)
    assertEquals(value, identifier.toString())
    assertEquals("89abcdef01234567", java.lang.Long.toHexString(identifier.keyId()))
  }

  @Test
  fun parseV6FingerprintWithoutTruncatingToKeyId() {
    val value = "0123456789abcdef".repeat(4)
    val identifier = PGPIdentifier.fromString("0x$value")
    assertIs<PGPIdentifier.Fingerprint>(identifier)
    assertEquals(value, identifier.toString())
    assertEquals("123456789abcdef", java.lang.Long.toHexString(identifier.keyId()).trimStart('0'))
  }

  @Test
  fun parseValidEmail() {
    val identifier = PGPIdentifier.fromString("john.doe@example.org")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.UserId }
  }

  @Test
  fun parseEmailWithoutTLD() {
    val identifier = PGPIdentifier.fromString("john.doe@example")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.UserId }
  }
}
