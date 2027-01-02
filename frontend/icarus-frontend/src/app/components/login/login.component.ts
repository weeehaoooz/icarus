import { Component, signal, inject } from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { AuthService } from '../../services/auth.service';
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

  readonly isLoading = signal(false);
  readonly errorMessage = signal<string | null>(null);

  onSubmit(): void {
    if (!this.username || !this.password) {
      this.errorMessage.set('Please enter both username and password.');
      return;
    }

    this.isLoading.set(true);
    this.errorMessage.set(null);

    const authRequestId = this.route.snapshot.queryParamMap.get('auth_request_id');
    if (authRequestId) {
      this.authService.completeAuthorize(authRequestId, this.username, this.password).subscribe({
        next: (res) => {
          this.isLoading.set(false);
          window.location.assign(res.redirect_uri);
        },
        error: (err) => {
          this.isLoading.set(false);
          this.errorMessage.set(
            err.error?.error || 'Invalid username or password. Please try again.'
          );
        }
      });
      return;
    }

    this.authService.login(this.username, this.password).subscribe({
      next: (res) => {
        this.isLoading.set(false);
        // A bootstrapped admin must set their own password first (Security WP4).
        this.router.navigate(res?.must_change_password ? ['/dashboard/profile-settings'] : ['/dashboard']);
      },
      error: (err) => {
        this.isLoading.set(false);
        this.errorMessage.set(
          err.error?.error || 'Invalid username or password. Please try again.'
        );
      }
    });
  }
}
