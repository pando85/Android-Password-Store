/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.ui.crypto

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.core.content.edit
import app.passwordstore.crypto.PGPIdentifier
import app.passwordstore.crypto.errors.IncorrectPassphraseException
import app.passwordstore.data.crypto.OpenPgpApiBackend
import app.passwordstore.obscure.ObscureStore
import app.passwordstore.util.extensions.toCharArray
import app.passwordstore.util.extensions.wipe
import app.passwordstore.util.settings.PreferenceKeys
import com.github.michaelbull.result.getError
import com.github.michaelbull.result.getOrThrow
import dagger.hilt.android.AndroidEntryPoint
import java.io.ByteArrayOutputStream
import java.io.File
import kotlinx.coroutines.withContext
import logcat.asLog
import logcat.logcat

/** Authenticates once and reads the names of the unknown entries of an obscured identity. */
@AndroidEntryPoint
class ObscureUnlockActivity : BasePGPActivity() {

  private var done = false

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    supportActionBar?.hide()
    requireKeysExist {
      requireDecryptionKeysExist(relativeParentPath) { ids -> getPersistentAndDecrypt(ids) }
    }
  }

  private fun pendingEntries(): List<File> {
    val first = File(fullPath)
    val directory = first.parentFile ?: return listOf(first)
    return ObscureStore.pending(directory, File(repoPath)).sortedBy { it != first }
  }

  override suspend fun decryptWithPassphrase(
    passphrases: Map<String, CharArray?>,
    identifiers: List<PGPIdentifier>,
    onSuccess: suspend (String) -> Unit,
  ) {
    val entries = withContext(dispatcherProvider.io()) { pendingEntries() }
    val resolvedKeys = repository.resolveDecryptionKeys(passphrases, identifiers)
    var unlockedWith: String? = null
    for (entry in entries) {
      val results =
        withContext(dispatcherProvider.io()) {
          repository.decrypt(
            passphrases,
            identifiers,
            entry.readBytes().inputStream(),
            ByteArrayOutputStream(),
            resolvedKeys,
          )
        }
      val last = results.lastOrNull()
      if (last != null && last.second.isOk) {
        unlockedWith = last.first
        val output = last.second.getOrThrow()
        val bytes = output.toByteArray()
        output.wipe()
        val chars = bytes.toCharArray()
        bytes.wipe()
        try {
          ObscureStore.remember(entry, chars, File(repoPath))
        } finally {
          chars.wipe()
        }
        continue
      }
      results.forEach { result -> result.second.getError()?.let { logcat { it.asLog() } } }
      // A broken entry after a successful one is skipped; it keeps its codename.
      if (unlockedWith != null) continue
      passphrases.values.forEach { it?.wipe() }
      val incorrect =
        results
          .filter { it.second.getError() is IncorrectPassphraseException }
          .onEach { result ->
            persistentPassphrases.edit { remove(result.first) }
            cachedPassphrases[result.first]?.wipe()
            cachedPassphrases.remove(result.first)
          }
          .isNotEmpty()
      if (incorrect) decrypt(identifiers, isError = true) else finish()
      return
    }
    unlockedWith?.let { onSuccess(it) }
    finishUnlock()
    if (!settings.getBoolean(PreferenceKeys.CACHE_PASSPHRASE, false)) {
      cachedPassphrases.values.forEach { it.wipe() }
      cachedPassphrases.clear()
    }
  }

  override suspend fun decryptWithOpenPgpProvider() {
    val entries = withContext(dispatcherProvider.io()) { pendingEntries() }
    for (entry in entries) {
      val ciphertext = withContext(dispatcherProvider.io()) { entry.readBytes() }
      val result = decryptUsingOpenPgpProvider(ciphertext)
      ciphertext.wipe()
      if (result !is OpenPgpApiBackend.OperationResult.Success) break
      val bytes = result.value
      val chars = bytes.toCharArray()
      bytes.wipe()
      try {
        ObscureStore.remember(entry, chars, File(repoPath))
      } finally {
        chars.wipe()
      }
    }
    finishUnlock()
  }

  private fun finishUnlock() {
    done = true
    File(fullPath).parentFile?.let { ObscureStore.skip(it, File(repoPath)) }
    setResult(RESULT_OK)
    finish()
  }

  override fun onDestroy() {
    if (!done) File(fullPath).parentFile?.let { ObscureStore.skip(it, File(repoPath)) }
    super.onDestroy()
  }

  companion object {

    fun newIntent(context: Context, entry: File, repositoryRoot: File): Intent {
      return Intent(context, ObscureUnlockActivity::class.java).apply {
        putExtra(EXTRA_FILE_PATH, entry.absolutePath)
        putExtra(EXTRA_REPO_PATH, repositoryRoot.absolutePath)
      }
    }
  }
}
