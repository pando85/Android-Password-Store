/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.obscure

import java.io.File
import java.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class ObscureStoreTest {

  @get:Rule val tempFolder = TemporaryFolder()

  private lateinit var root: File
  private lateinit var hidden: File

  @BeforeTest
  fun setup() {
    ObscureStore.clear()
    root = tempFolder.newFolder("store")
    File(root, ".gpg-id").writeText("ABC\n")
    hidden = File(root, "HG").apply { mkdirs() }
    File(hidden, ".gpg-id").writeText("ABC\n# obscure\n")
  }

  private fun entry(directory: File, name: String) =
    File(directory.apply { mkdirs() }, "$name.gpg").apply { writeText("x") }

  @Test
  fun markerHasNoInheritance() {
    val nested = File(hidden, "Inner").apply { mkdirs() }
    assertTrue(ObscureStore.isObscured(File(hidden, "Sites"), root))
    assertFalse(ObscureStore.isObscured(root, root))
    File(nested, ".gpg-id").writeText("DEF\n")
    assertFalse(ObscureStore.isObscured(nested, root))
  }

  @Test
  fun serviceLineIsReadAndReplaced() {
    val content = "pw\nlogin: me\nservice: Old\n".toCharArray()
    assertEquals("Old", ObscureStore.serviceOf(content))
    assertNull(ObscureStore.serviceOf("service: x".toCharArray()))
    assertEquals(
      "pw\nservice: New\nlogin: me\n",
      String(ObscureStore.withService(content, "New")),
    )
    assertEquals(
      "login: me\n",
      String(ObscureStore.withoutService("service: a\nlogin: me".toCharArray())),
    )
  }

  @Test
  fun disablingObscuringRequiresServiceMetadataForEveryEntry() {
    val first = entry(hidden, "Rixta")
    val second = entry(hidden, "Vemla")
    val contents =
      linkedMapOf(
        first to "pw1\nservice: Mail".toCharArray(),
        second to "pw2\nlogin: user".toCharArray(),
      )

    val error = assertFailsWith<IOException> {
      ObscureStore.serviceNamesForDeobscuring(contents)
    }

    assertTrue(error.message.orEmpty().contains("Vemla.gpg"))
    assertTrue(error.message.orEmpty().contains("1 entry"))
  }

  @Test
  fun disablingObscuringReturnsEveryServiceNameWhenAllArePresent() {
    val first = entry(hidden, "Rixta")
    val second = entry(hidden, "Vemla")
    val names =
      ObscureStore.serviceNamesForDeobscuring(
        linkedMapOf(
          first to "pw1\nservice: Mail".toCharArray(),
          second to "pw2\nservice: Social/Matrix".toCharArray(),
        )
      )

    assertEquals("Mail", names[first])
    assertEquals("Social/Matrix", names[second])
  }

  @Test
  fun enablingObscuringRejectsExistingServiceMetadataWithoutPartialAcceptance() {
    val first = entry(hidden, "Rixta")
    val second = entry(hidden, "Vemla")
    val contents =
      linkedMapOf(
        first to "pw1\nlogin: user".toCharArray(),
        second to "pw2\nservice: User supplied value".toCharArray(),
      )

    val error = assertFailsWith<IOException> {
      ObscureStore.requireNoExistingServiceMetadata(contents)
    }

    assertTrue(error.message.orEmpty().contains("Vemla.gpg"))
    assertTrue(error.message.orEmpty().contains("1 entry"))
  }

  @Test
  fun enablingObscuringAllowsEntriesWithoutServiceMetadata() {
    val file = entry(hidden, "Rixta")
    ObscureStore.requireNoExistingServiceMetadata(
      mapOf(file to "pw\nlogin: user".toCharArray())
    )
  }

  @Test
  fun newEntryGetsACodename() {
    val plan = ObscureStore.planWrite(null, hidden, "Instagram", root)
    assertTrue(plan.obscured)
    assertEquals("Instagram", plan.label)
    assertTrue(
      Regex("[BCDFGLMNPRSTVZ][aeiou][bcdfglmnprstvz][aeiou][bcdfglmnprstvz]")
        .matches(plan.destination.nameWithoutExtension)
    )
  }

  @Test
  fun editKeepsCodenameAndDoesNotNameAnUnnamedEntry() {
    val source = entry(hidden, "Rixta")
    val renamed = ObscureStore.planWrite(source, hidden, "Mail", root)
    assertEquals(source, renamed.destination)
    assertEquals("Mail", renamed.label)
    assertNull(ObscureStore.planWrite(source, hidden, "Rixta", root).label)
  }

  @Test
  fun entryMovedIntoObscuredIdentityKeepsItsNameInside() {
    val source = entry(File(root, "Web"), "site")
    val plan = ObscureStore.planWrite(source, hidden, "site", root)
    assertEquals("site", plan.label)
    assertNotEquals("site", plan.destination.nameWithoutExtension)
    ObscureStore.commitWrite(plan, byteArrayOf(1))
    assertFalse(source.exists())
    assertTrue(plan.destination.isFile)
  }

  @Test
  fun plainIdentityRefusesSeparatorsAndOverwrite() {
    entry(root, "taken")
    assertFailsWith<IllegalArgumentException> { ObscureStore.planWrite(null, root, "a/b", root) }
    assertFailsWith<IOException> { ObscureStore.planWrite(null, root, "taken", root) }
  }

  @Test
  fun namesAreUnlockedOnceAndForgottenOnChange() {
    val file = entry(hidden, "Rixta")
    assertEquals(file.name, ObscureStore.claimForDirectory(hidden, root)?.name)
    assertNull(ObscureStore.claimForDirectory(hidden, root))
    ObscureStore.remember(file, "pw\nservice: Mail".toCharArray(), root)
    assertEquals("Mail", ObscureStore.name(file, root))
    assertTrue(ObscureStore.pending(hidden, root).isEmpty())
    file.writeText("changed")
    assertNull(ObscureStore.name(file, root))
    assertEquals(1, ObscureStore.pending(hidden, root).size)
  }

  @Test
  fun moveAcrossIdentitiesIsRefused() {
    val file = entry(hidden, "Rixta")
    ObscureStore.checkMove(file, File(hidden, "Sub/Rixta.gpg"), root)
    assertFailsWith<ObscureStore.MoveRefusedException> {
      ObscureStore.checkMove(file, File(root, "Rixta.gpg"), root)
    }
    assertFailsWith<ObscureStore.MoveRefusedException> {
      ObscureStore.checkMove(File(hidden, ".gpg-id"), File(root, ".gpg-id"), root)
    }
  }

  @Test
  fun rewritingGpgIdKeepsTheMarker() {
    val gpgId = File(hidden, ".gpg-id")
    ObscureStore.writeGpgId(gpgId, "DEF")
    assertEquals("DEF\n# obscure\n", gpgId.readText())
  }
}
