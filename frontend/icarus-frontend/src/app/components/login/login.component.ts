import { Component, signal, inject } from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { AuthService, MFAOptions } from '../../services/auth.service';
import { ThemeService } from '../../services/theme.service';

// Talos UI
import { TalosFormFieldComponent, TalosInputDirective } from '@talos-ui/angular/form';
import { TalosButtonDirective } from '@talos-ui/angular/button';
import { TalosAlertComponent } from '@talos-ui/angular/feedback';
import { TalosCardComponent, TalosCardBodyComponent } from '@talos-ui/angular/layout';

// Lucide Icons
import { LucideMoon, LucideSun } from '@lucide/angular';

@Component({
  selector: 'app-login',
  imports: [
    FormsModule,
    TalosFormFieldComponent,
    TalosInputDirective,
    TalosButtonDirective,
    TalosAlertComponent,
    TalosCardComponent,
    TalosCardBodyComponent,
    LucideMoon,
    LucideSun
  ],
  templateUrl: './login.component.html',
  styleUrl: './login.component.scss'
})
export class LoginComponent {
  readonly themeService = inject(ThemeService);
  private readonly authService = inject(AuthService);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);

  username = '';
  password = '';
  totpCode = '';
  recoveryCode = '';

  readonly isLoading = signal(false);
  readonly isPasskeyLoading = signal(false);
  readonly errorMessage = signal<string | null>(null);
  readonly mfaRequired = signal(false);
  readonly useRecoveryCode = signal(false);
  readonly authRequestId = this.route.snapshot.queryParamMap.get('auth_request_id');
  readonly supportsPasskeys = typeof PublicKeyCredential !== 'undefined';

  toggleRecoveryMode(): void {
    this.useRecoveryCode.update(v => !v);
    this.totpCode = '';
    this.recoveryCode = '';
    this.errorMessage.set(null);
  }

  private currentMFAOptions(): MFAOptions | undefined {
    if (!this.mfaRequired()) return undefined;
    return this.useRecoveryCode()
      ? { recovery_code: this.recoveryCode.trim() }
      : { totp_code: this.totpCode.trim() };
  }

  onSubmit(): void {
    if (!this.username || !this.password) {
      this.errorMessage.set('Please enter both username and password.');
      return;
    }

    if (this.mfaRequired()) {
      const code = this.useRecoveryCode() ? this.recoveryCode.trim() : this.totpCode.trim();
      if (!code) {
        this.errorMessage.set(
          this.useRecoveryCode()
            ? 'Please enter a recovery code.'
            : 'Please enter the 6-digit code from your authenticator app.'
        );
        return;
      }
    }

    this.isLoading.set(true);
    this.errorMessage.set(null);

    const mfa = this.currentMFAOptions();
    if (this.authRequestId) {
      this.authService.completeAuthorize(this.authRequestId, this.username, this.password, mfa).subscribe({
        next: (res) => {
          this.isLoading.set(false);
          window.location.assign(res.redirect_uri);
        },
        error: (err) => this.handleLoginError(err)
      });
      return;
    }

    this.authService.login(this.username, this.password, mfa).subscribe({
      next: (res) => {
        this.isLoading.set(false);
        // A bootstrapped admin must set their own password first (Security WP4).
        this.router.navigate(res?.must_change_password ? ['/dashboard/profile-settings'] : ['/dashboard']);
      },
      error: (err) => this.handleLoginError(err)
    });
  }

  async onPasskeyLogin(): Promise<void> {
    if (!this.username.trim()) {
      this.errorMessage.set('Enter your username first to sign in with a passkey.');
      return;
    }
    this.isPasskeyLoading.set(true);
    this.errorMessage.set(null);
    try {
      const res = await this.authService.loginWithPasskey(this.username.trim());
      this.router.navigate(res?.must_change_password ? ['/dashboard/profile-settings'] : ['/dashboard']);
    } catch (err: any) {
      this.errorMessage.set(err?.error?.error || err?.message || 'Passkey sign-in failed.');
    } finally {
      this.isPasskeyLoading.set(false);
    }
  }

  private handleLoginError(err: any): void {
    this.isLoading.set(false);
    if (err?.status === 403 && err?.error?.error === 'mfa_required') {
      this.mfaRequired.set(true);
      this.errorMessage.set(null);
      return;
    }
    this.errorMessage.set(
      err?.error?.error || 'Invalid username or password. Please try again.'
    );
  }
}
