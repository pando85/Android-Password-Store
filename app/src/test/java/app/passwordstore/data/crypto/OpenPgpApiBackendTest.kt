/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.data.crypto

import android.app.PendingIntent
import android.content.Intent
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.runner.RunWith
import org.openintents.openpgp.OpenPgpMetadata
import org.openintents.openpgp.util.OpenPgpApi
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

@RunWith(RobolectricTestRunner::class)
class OpenPgpApiBackendTest {

  @Test
  fun `decrypt returns provider output on success`(): Unit = runBlocking {
    val executor = FakeExecutor { _, _, _, _ ->
      OpenPgpApiCall(result(OpenPgpApi.RESULT_CODE_SUCCESS), byteArrayOf(1, 2, 3))
    }
    val backend = OpenPgpApiBackend(executor)

    val result = backend.decrypt("provider", byteArrayOf(9))

    assertContentEquals(
      byteArrayOf(1, 2, 3),
      assertIs<OpenPgpApiBackend.OperationResult.Success<ByteArray>>(result).value,
    )
  }

  @Test
  fun `decrypt accepts matching size metadata`(): Unit = runBlocking {
    val plaintext = byteArrayOf(1, 2, 3)
    val executor = FakeExecutor { _, _, _, _ -> OpenPgpApiCall(successWithSize(3), plaintext) }

    val operation = OpenPgpApiBackend(executor).decrypt("provider", byteArrayOf(9))

    assertContentEquals(
      byteArrayOf(1, 2, 3),
      assertIs<OpenPgpApiBackend.OperationResult.Success<ByteArray>>(operation).value,
    )
  }

  @Test
  fun `decrypt rejects inconsistent size metadata and wipes output`(): Unit = runBlocking {
    for (reportedSize in listOf(0L, 2L, 4L)) {
      val plaintext = byteArrayOf(1, 2, 3)
      val executor = FakeExecutor { _, _, _, _ ->
        OpenPgpApiCall(successWithSize(reportedSize), plaintext)
      }

      val operation = OpenPgpApiBackend(executor).decrypt("provider", byteArrayOf(9))

      assertIs<OpenPgpProviderException>(
        assertIs<OpenPgpApiBackend.OperationResult.Failure>(operation).error
      )
      assertContentEquals(ByteArray(3), plaintext)
    }
  }

  @Test
  fun `decrypt accepts unknown size metadata`(): Unit = runBlocking {
    val executor = FakeExecutor { _, _, _, _ ->
      OpenPgpApiCall(successWithSize(-1), byteArrayOf(1))
    }

    val operation = OpenPgpApiBackend(executor).decrypt("provider", byteArrayOf(9))

    assertContentEquals(
      byteArrayOf(1),
      assertIs<OpenPgpApiBackend.OperationResult.Success<ByteArray>>(operation).value,
    )
  }

  @Test
  fun `decrypt rejects empty plaintext even without size metadata`(): Unit = runBlocking {
    val responses =
      listOf(result(OpenPgpApi.RESULT_CODE_SUCCESS), successWithSize(0), successWithSize(101))
    for (response in responses) {
      val executor = FakeExecutor { _, _, _, _ -> OpenPgpApiCall(response, byteArrayOf()) }

      val operation = OpenPgpApiBackend(executor).decrypt("provider", byteArrayOf(9))

      assertIs<OpenPgpProviderException>(
        assertIs<OpenPgpApiBackend.OperationResult.Failure>(operation).error
      )
    }
  }

  @Test
  fun `transactions are coordinated across backend instances`(): Unit = runBlocking {
    val firstEntered = CompletableDeferred<Unit>()
    val releaseFirst = CompletableDeferred<Unit>()
    val secondEntered = CompletableDeferred<Unit>()
    val firstBackend =
      OpenPgpApiBackend(
        FakeExecutor { _, _, _, _ ->
          firstEntered.complete(Unit)
          releaseFirst.await()
          OpenPgpApiCall(result(OpenPgpApi.RESULT_CODE_SUCCESS), byteArrayOf(1))
        }
      )
    val secondBackend =
      OpenPgpApiBackend(
        FakeExecutor { _, _, _, _ ->
          secondEntered.complete(Unit)
          OpenPgpApiCall(result(OpenPgpApi.RESULT_CODE_SUCCESS), byteArrayOf(2))
        }
      )
    val first =
      async(start = CoroutineStart.UNDISPATCHED) {
        firstBackend.decrypt("provider", byteArrayOf(9))
      }
    firstEntered.await()
    val second =
      async(start = CoroutineStart.UNDISPATCHED) {
        secondBackend.getPublicKey("provider", 123L)
      }

    try {
      assertFalse(secondEntered.isCompleted)
    } finally {
      releaseFirst.complete(Unit)
    }
    assertContentEquals(
      byteArrayOf(1),
      assertIs<OpenPgpApiBackend.OperationResult.Success<ByteArray>>(first.await()).value,
    )
    assertContentEquals(
      byteArrayOf(2),
      assertIs<OpenPgpApiBackend.OperationResult.Success<ByteArray>>(second.await()).value,
    )
  }

  @Test
  fun `authentication does not hold the transaction lock`(): Unit = runBlocking {
    val pendingIntent =
      PendingIntent.getActivity(
        RuntimeEnvironment.getApplication(),
        9,
        Intent("interaction"),
        PendingIntent.FLAG_IMMUTABLE,
      )
    val authenticating = CompletableDeferred<Unit>()
    val resumeAuthentication = CompletableDeferred<Unit>()
    val otherEntered = CompletableDeferred<Unit>()
    var attempts = 0
    val backend =
      OpenPgpApiBackend(
        FakeExecutor { _, _, _, _ ->
          if (attempts++ == 0) {
            OpenPgpApiCall(
              result(OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED).apply {
                putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
              },
              byteArrayOf(),
            )
          } else {
            OpenPgpApiCall(successWithSize(1), byteArrayOf(7))
          }
        }
      )
    val otherBackend =
      OpenPgpApiBackend(
        FakeExecutor { _, _, _, _ ->
          otherEntered.complete(Unit)
          OpenPgpApiCall(result(OpenPgpApi.RESULT_CODE_SUCCESS), byteArrayOf())
        }
      )
    val first =
      async(start = CoroutineStart.UNDISPATCHED) {
        backend.decrypt(
          "provider",
          byteArrayOf(9),
          OpenPgpApiBackend.InteractionHandler {
            authenticating.complete(Unit)
            resumeAuthentication.await()
            OpenPgpApiBackend.InteractionResult.Completed(Intent(OpenPgpApi.ACTION_DECRYPT_VERIFY))
          },
        )
      }
    authenticating.await()
    val second =
      async(start = CoroutineStart.UNDISPATCHED) {
        otherBackend.checkPermission("provider")
      }

    try {
      assertTrue(otherEntered.isCompleted)
    } finally {
      resumeAuthentication.complete(Unit)
    }
    assertIs<OpenPgpApiBackend.OperationResult.Success<Unit>>(second.await())
    assertContentEquals(
      byteArrayOf(7),
      assertIs<OpenPgpApiBackend.OperationResult.Success<ByteArray>>(first.await()).value,
    )
  }

  @Test
  fun `decrypt forwards the caller output limit`(): Unit = runBlocking {
    var seenLimit = 0L
    val executor = FakeExecutor { _, _, _, maxOutputBytes ->
      seenLimit = maxOutputBytes
      OpenPgpApiCall(result(OpenPgpApi.RESULT_CODE_SUCCESS), byteArrayOf(1))
    }
    val backend = OpenPgpApiBackend(executor)

    backend.decrypt("provider", byteArrayOf(9), maxOutputBytes = 1234L)

    assertEquals(1234L, seenLimit)
  }

  @Test
  fun `bounded provider output remembers overflow after the write fails`() {
    val output = BoundedByteArrayOutputStream(3)
    output.write(byteArrayOf(1, 2, 3))

    assertFailsWith<OpenPgpOutputLimitExceededException> { output.write(4) }
    assertFailsWith<OpenPgpOutputLimitExceededException> { output.throwIfLimitExceeded() }
    output.wipe()
  }

  @Test
  fun `provider continuation intent is used after user interaction`(): Unit = runBlocking {
    val pendingIntent =
      PendingIntent.getActivity(
        RuntimeEnvironment.getApplication(),
        7,
        Intent("interaction"),
        PendingIntent.FLAG_IMMUTABLE,
      )
    val seenActions = mutableListOf<String?>()
    val executor = FakeExecutor { _, request, _, _ ->
      seenActions += request.action
      if (seenActions.size == 1) {
        OpenPgpApiCall(
          result(OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED).apply {
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
          },
          byteArrayOf(),
        )
      } else {
        OpenPgpApiCall(result(OpenPgpApi.RESULT_CODE_SUCCESS), byteArrayOf(4))
      }
    }
    val backend = OpenPgpApiBackend(executor)

    val operation =
      backend.decrypt(
        "provider",
        byteArrayOf(9),
        OpenPgpApiBackend.InteractionHandler {
          OpenPgpApiBackend.InteractionResult.Completed(Intent("continued"))
        },
      )

    assertIs<OpenPgpApiBackend.OperationResult.Success<ByteArray>>(operation)
    assertEquals(
      listOf<String?>(OpenPgpApi.ACTION_DECRYPT_VERIFY, "continued"),
      seenActions,
    )
  }

  @Test
  fun `interaction is surfaced when no foreground handler exists`(): Unit = runBlocking {
    val pendingIntent =
      PendingIntent.getActivity(
        RuntimeEnvironment.getApplication(),
        8,
        Intent("interaction"),
        PendingIntent.FLAG_IMMUTABLE,
      )
    val executor = FakeExecutor { _, _, _, _ ->
      OpenPgpApiCall(
        result(OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED).apply {
          putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        },
        byteArrayOf(),
      )
    }

    val operation = OpenPgpApiBackend(executor).decrypt("provider", byteArrayOf(9))

    assertIs<OpenPgpApiBackend.OperationResult.UserInteractionRequired>(operation)
  }

  private fun successWithSize(size: Long): Intent =
    result(OpenPgpApi.RESULT_CODE_SUCCESS).apply {
      putExtra(OpenPgpApi.RESULT_METADATA, OpenPgpMetadata("", "text/plain", 0L, size))
    }

  private fun result(code: Int): Intent = Intent().apply { putExtra(OpenPgpApi.RESULT_CODE, code) }

  private class FakeExecutor(
    private val executeBlock: suspend (String, Intent, ByteArray?, Long) -> OpenPgpApiCall
  ) : OpenPgpApiExecutor {
    override fun providers(): List<OpenPgpApiBackend.Provider> = emptyList()

    override suspend fun execute(
      providerPackage: String,
      request: Intent,
      input: ByteArray?,
      maxOutputBytes: Long,
    ): OpenPgpApiCall = executeBlock(providerPackage, request, input, maxOutputBytes)
  }
}
