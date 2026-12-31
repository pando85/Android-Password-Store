/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.onboarding.fragments

import android.content.SharedPreferences
import android.os.Bundle
import android.view.View
import androidx.core.content.edit
import androidx.core.view.ViewCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import app.passwordstore.R
import app.passwordstore.data.crypto.OpenPgpActivityInteractionHandler
import app.passwordstore.data.crypto.OpenPgpApiBackend
import app.passwordstore.databinding.FragmentOpenPgpBackendBinding
import app.passwordstore.injection.prefs.SettingsPreferences
import app.passwordstore.ui.onboarding.activity.OnboardingActivity
import app.passwordstore.util.extensions.performTransactionWithBackStack
import app.passwordstore.util.extensions.viewBinding
import app.passwordstore.util.extensions.windowInsetsLambda
import app.passwordstore.util.settings.PreferenceKeys
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject
import kotlinx.coroutines.launch

@AndroidEntryPoint
class OpenPgpBackendFragment : Fragment(R.layout.fragment_open_pgp_backend) {

  @Inject lateinit var backend: OpenPgpApiBackend
  @Inject @SettingsPreferences lateinit var settings: SharedPreferences

  private val binding by viewBinding(FragmentOpenPgpBackendBinding::bind)
  private val interactionHandler: OpenPgpActivityInteractionHandler
    get() = (requireActivity() as OnboardingActivity).openPgpInteractionHandler

  override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
    super.onViewCreated(view, savedInstanceState)
    ViewCompat.setOnApplyWindowInsetsListener(view, windowInsetsLambda)

    with(binding) {
      useInternal.setOnClickListener {
        settings.edit { remove(PreferenceKeys.OPENPGP_PROVIDER_PACKAGE) }
        continueOnboarding()
      }
      chooseExternal.setOnClickListener { showProviderPicker() }
      configureLater.setOnClickListener { continueOnboarding() }
    }
  }

  private fun showProviderPicker() {
    val providers = backend.providers()
    if (providers.isEmpty()) {
      MaterialAlertDialogBuilder(requireContext())
        .setMessage(R.string.openpgp_setup_no_providers)
        .setPositiveButton(android.R.string.ok, null)
        .show()
      return
    }

    MaterialAlertDialogBuilder(requireContext())
      .setTitle(R.string.pref_openpgp_provider_title)
      .setItems(providers.map { "${it.label} (${it.packageName})" }.toTypedArray()) { dialog, which ->
        dialog.dismiss()
        val provider = providers[which]
        viewLifecycleOwner.lifecycleScope.launch {
          when (val result = backend.checkPermission(provider.packageName, interactionHandler)) {
            is OpenPgpApiBackend.OperationResult.Success -> {
              settings.edit {
                putString(PreferenceKeys.OPENPGP_PROVIDER_PACKAGE, provider.packageName)
              }
              continueOnboarding()
            }
            OpenPgpApiBackend.OperationResult.Cancelled -> Unit
            is OpenPgpApiBackend.OperationResult.UserInteractionRequired ->
              showProviderError(getString(R.string.openpgp_provider_interaction_failed))
            is OpenPgpApiBackend.OperationResult.Failure ->
              showProviderError(
                getString(
                  R.string.openpgp_setup_selection_error,
                  result.error.message ?: getString(R.string.error),
                )
              )
          }
        }
      }
      .setNegativeButton(R.string.dialog_cancel, null)
      .show()
  }

  private fun showProviderError(message: String) {
    if (!isAdded) return
    MaterialAlertDialogBuilder(requireContext())
      .setTitle(R.string.pref_openpgp_provider_title)
      .setMessage(message)
      .setPositiveButton(android.R.string.ok, null)
      .show()
  }

  private fun continueOnboarding() {
    parentFragmentManager.performTransactionWithBackStack(CloneFragment.newInstance())
  }

  companion object {
    fun newInstance() = OpenPgpBackendFragment()
  }
}
