import { Component, signal, inject, OnInit } from '@angular/core';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AuthService, PasskeyCredential } from '../../services/auth.service';

// Talos UI
import {
  TalosFormFieldComponent,
  TalosInputDirective,
  TalosPasswordInputComponent
} from '@talos-ui/angular/form';
import { TalosButtonDirective } from '@talos-ui/angular/button';
import { TalosAlertComponent, TalosSpinnerComponent } from '@talos-ui/angular/feedback';
import { TalosCardComponent, TalosCardBodyComponent } from '@talos-ui/angular/layout';

interface UserProfile {
  id: number;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  roles?: string[];
}

@Component({
  selector: 'app-profile-settings',
  imports: [
    DatePipe,
    FormsModule,
    TalosInputDirective,
    TalosPasswordInputComponent,
    TalosButtonDirective,
    TalosAlertComponent,
    TalosSpinnerComponent,
    TalosCardComponent,
    TalosCardBodyComponent,
    TalosFormFieldComponent
  ],
  templateUrl: './profile-settings.component.html',
  styleUrl: './profile-settings.component.scss'
})
export class ProfileSettingsComponent implements OnInit {
  private readonly authService = inject(AuthService);
  readonly mustChangePassword = this.authService.mustChangePassword;
  readonly supportsPasskeys = typeof PublicKeyCredential !== 'undefined';

  readonly userProfile = signal<UserProfile | null>(null);
  readonly isLoadingProfile = signal(false);
  readonly isUpdatingProfile = signal(false);
  readonly isChangingPassword = signal(false);
  readonly profileError = signal<string | null>(null);

  // Profile Form
  profileForm = {
    firstName: '',
    lastName: '',
    email: ''
  };
  readonly profileSuccessMessage = signal<string | null>(null);
  readonly profileErrorMessage = signal<string | null>(null);

  // Password Form
  passwordForm = {
    oldPassword: '',
    newPassword: '',
    confirmPassword: ''
  };
  readonly passwordSuccessMessage = signal<string | null>(null);
  readonly passwordErrorMessage = signal<string | null>(null);

  // TOTP MFA state (Phase 4 WP3)
  readonly totpSecret = signal<string | null>(null);
  readonly totpUri = signal<string | null>(null);
  readonly recoveryCodes = signal<string[]>([]);
  readonly totpBusy = signal(false);
  readonly totpMessage = signal<string | null>(null);
  readonly totpError = signal<string | null>(null);
  totpVerifyCode = '';
  totpDisableCode = '';

  // Passkeys / WebAuthn state (Phase 5 WP3)
  readonly passkeys = signal<PasskeyCredential[]>([]);
  readonly passkeysLoading = signal(false);
  readonly passkeyBusy = signal(false);
  readonly passkeyMessage = signal<string | null>(null);
  readonly passkeyError = signal<string | null>(null);
  passkeyName = '';

  ngOnInit(): void {
    this.loadUserProfile();
    this.loadPasskeys();
  }

  loadUserProfile(): void {
    this.isLoadingProfile.set(true);
    this.profileError.set(null);
    this.authService.getProfile().subscribe({
      next: (data) => {
        this.userProfile.set(data);
        this.profileForm = {
          firstName: data.first_name || '',
          lastName: data.last_name || '',
          email: data.email || ''
        };
        this.isLoadingProfile.set(false);
      },
      error: () => {
        this.profileError.set('Failed to load profile details.');
        this.isLoadingProfile.set(false);
      }
    });
  }

  updateProfile(): void {
    this.profileSuccessMessage.set(null);
    this.profileErrorMessage.set(null);
    this.isUpdatingProfile.set(true);

    this.authService.updateProfile({
      first_name: this.profileForm.firstName,
      last_name: this.profileForm.lastName,
      email: this.profileForm.email
    }).subscribe({
      next: () => {
        this.profileSuccessMessage.set('Profile updated successfully.');
        this.isUpdatingProfile.set(false);
        this.loadUserProfile();
      },
      error: (err) => {
        this.profileErrorMessage.set(err.error?.error || 'Failed to update profile.');
        this.isUpdatingProfile.set(false);
      }
    });
  }

  changePassword(): void {
    this.passwordSuccessMessage.set(null);
    this.passwordErrorMessage.set(null);

    if (this.passwordForm.newPassword !== this.passwordForm.confirmPassword) {
      this.passwordErrorMessage.set('New passwords do not match.');
      return;
    }

    this.isChangingPassword.set(true);
    this.authService.changePassword({
      old_password: this.passwordForm.oldPassword,
      new_password: this.passwordForm.newPassword
    }).subscribe({
      next: () => {
        this.passwordSuccessMessage.set('Password changed successfully.');
        if (this.mustChangePassword()) {
          // Get a token with the account's roles now that the change is done.
          this.authService.refresh().subscribe();
        }
        this.passwordForm = { oldPassword: '', newPassword: '', confirmPassword: '' };
        this.isChangingPassword.set(false);
      },
      error: (err) => {
        this.passwordErrorMessage.set(err.error?.error || 'Failed to change password.');
        this.isChangingPassword.set(false);
      }
    });
  }

  // --- TOTP MFA Actions ---

  enrollTOTP(): void {
    this.totpBusy.set(true);
    this.totpError.set(null);
    this.totpMessage.set(null);
    this.recoveryCodes.set([]);

    this.authService.enrollTOTP().subscribe({
      next: (res) => {
        this.totpSecret.set(res.secret);
        this.totpUri.set(res.otpauth_uri);
        this.totpBusy.set(false);
      },
      error: (err) => {
        this.totpError.set(err.error?.error || 'Failed to start TOTP setup.');
        this.totpBusy.set(false);
      }
    });
  }

  verifyTOTP(): void {
    const code = this.totpVerifyCode.trim();
    if (!code) {
      this.totpError.set('Enter the 6-digit code from your authenticator app.');
      return;
    }
    this.totpBusy.set(true);
    this.totpError.set(null);
    this.totpMessage.set(null);

    this.authService.verifyTOTP(code).subscribe({
      next: (res) => {
        this.totpSecret.set(null);
        this.totpUri.set(null);
        this.totpVerifyCode = '';
        this.recoveryCodes.set(res.recovery_codes || []);
        this.totpMessage.set('Two-factor authentication is now enabled.');
        this.totpBusy.set(false);
      },
      error: (err) => {
        this.totpError.set(err.error?.error || 'Invalid verification code.');
        this.totpBusy.set(false);
      }
    });
  }

  disableTOTP(): void {
    const raw = this.totpDisableCode.trim();
    if (!raw) {
      this.totpError.set('Enter a current 6-digit TOTP code or recovery code to disable MFA.');
      return;
    }
    this.totpBusy.set(true);
    this.totpError.set(null);
    this.totpMessage.set(null);

    const payload = /^\d{6}$/.test(raw) ? { code: raw } : { recovery_code: raw };
    this.authService.disableTOTP(payload).subscribe({
      next: () => {
        this.totpDisableCode = '';
        this.recoveryCodes.set([]);
        this.totpMessage.set('Two-factor authentication has been disabled.');
        this.totpBusy.set(false);
      },
      error: (err) => {
        this.totpError.set(err.error?.error || 'Failed to disable two-factor authentication.');
        this.totpBusy.set(false);
      }
    });
  }

  // --- Passkey Actions ---

  loadPasskeys(): void {
    this.passkeysLoading.set(true);
    this.authService.listPasskeys().subscribe({
      next: (items) => {
        this.passkeys.set(items || []);
        this.passkeysLoading.set(false);
      },
      error: () => {
        this.passkeysLoading.set(false);
      }
    });
  }

  async registerPasskey(): Promise<void> {
    this.passkeyBusy.set(true);
    this.passkeyError.set(null);
    this.passkeyMessage.set(null);
    try {
      const label = this.passkeyName.trim() || 'Passkey';
      await this.authService.registerPasskey(label);
      this.passkeyName = '';
      this.passkeyMessage.set('Passkey registered successfully.');
      this.loadPasskeys();
    } catch (err: any) {
      this.passkeyError.set(err?.error?.error || err?.message || 'Failed to register passkey.');
    } finally {
      this.passkeyBusy.set(false);
    }
  }

  removePasskey(id: string): void {
    this.passkeyBusy.set(true);
    this.passkeyError.set(null);
    this.passkeyMessage.set(null);
    this.authService.deletePasskey(id).subscribe({
      next: () => {
        this.passkeyMessage.set('Passkey removed.');
        this.passkeyBusy.set(false);
        this.loadPasskeys();
      },
      error: (err) => {
        this.passkeyError.set(err.error?.error || 'Failed to remove passkey.');
        this.passkeyBusy.set(false);
      }
    });
  }
}
