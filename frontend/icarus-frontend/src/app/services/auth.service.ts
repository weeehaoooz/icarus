import { Injectable, inject, signal, computed } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Router } from '@angular/router';
import { Observable, tap, catchError, of, map } from 'rxjs';
import { environment } from '../../environments/environment';


/** Platform admin role ID (icarus-common authz.PlatformAdminRole). */
export const PLATFORM_ADMIN_ROLE = 'icarus-auth-ms:admin';

export interface DecodedToken {
	/** Immutable public UUID of the user or client (Phase 2 WP3). Not for display. */
	sub: string;
	/** Username or client_id: use this to show who is signed in. */
	preferred_username?: string;
	principal_type: 'user' | 'client';
	email?: string;
	groups?: string[];
	tenant_id?: string;
	module_code?: string;
	roles?: string[];
	permissions?: string[];
	owned_modules?: string[];
	exp: number;
}

export interface UserSummary {
	id: number;
	username: string;
	first_name: string;
	last_name: string;
}


@Injectable({
	providedIn: 'root'
})
export class AuthService {
	private readonly http = inject(HttpClient);
	private readonly router = inject(Router);
	private readonly apiUrl = environment.apiAuth;

	// Signals for state
	readonly accessToken = signal<string | null>(localStorage.getItem('access_token'));
	readonly refreshToken = signal<string | null>(localStorage.getItem('refresh_token'));
	// Set by auth-ms for a bootstrapped admin (Security WP4): until the password is
	// changed, tokens carry no roles. Cleared by the next refresh after the change.
	readonly mustChangePassword = signal<boolean>(localStorage.getItem('must_change_password') === 'true');

	readonly currentUser = computed(() => {
		const token = this.accessToken();
		if (!token) return null;
		try {
			const payload = token.split('.')[1];
			const decoded = JSON.parse(atob(payload)) as DecodedToken;
			return decoded;
		} catch (e) {
			return null;
		}
	});

	readonly isLoggedIn = computed(() => this.currentUser() !== null);
	readonly isAdmin = computed(() => {
		const user = this.currentUser();
		// Token roles are role IDs since Phase 2 WP4; a platform admin holds the auth-ms
		// admin role in an unscoped token (UI gating only; services enforce it).
		return (!user?.tenant_id && !user?.module_code && user?.roles?.includes(PLATFORM_ADMIN_ROLE)) || false;
	});
	readonly isModuleOwner = computed(() => {
		const user = this.currentUser();
		return (user?.owned_modules && user.owned_modules.length > 0) || false;
	});

	login(username: string, password: string): Observable<any> {
		return this.http.post<any>(`${this.apiUrl}/login`, { username, password }).pipe(
			tap(res => {
				if (res.access_token && res.refresh_token) {
					localStorage.setItem('access_token', res.access_token);
					localStorage.setItem('refresh_token', res.refresh_token);
					this.accessToken.set(res.access_token);
					this.refreshToken.set(res.refresh_token);
					this.setMustChangePassword(!!res.must_change_password);
				}
			})
		);
	}

	/**
	 * Completes a hosted OIDC /authorize request (Phase 3 SSO). Does not store
	 * tokens in localStorage; the OP sets an HttpOnly IdP session cookie and
	 * returns the RP callback redirect_uri carrying the single-use code.
	 */
	completeAuthorize(authRequestId: string, username: string, password: string): Observable<{ redirect_uri: string }> {
		return this.http.post<{ redirect_uri: string }>(
			`${this.apiUrl}/oauth/authorize/complete`,
			{ auth_request_id: authRequestId, username, password },
			{ withCredentials: true }
		);
	}

	private setMustChangePassword(value: boolean): void {
		if (value) {
			localStorage.setItem('must_change_password', 'true');
		} else {
			localStorage.removeItem('must_change_password');
		}
		this.mustChangePassword.set(value);
	}

	logout(): void {
		this.setMustChangePassword(false);
		localStorage.removeItem('access_token');
		localStorage.removeItem('refresh_token');
		this.accessToken.set(null);
		this.refreshToken.set(null);
		this.router.navigate(['/login']);
	}

	getAuthHeaders(): { Authorization: string } {
		const token = this.accessToken();
		return { Authorization: token ? `Bearer ${token}` : '' };
	}

	// Try to refresh the access token.
	// Returns the new access token string on success, or null on failure.
	refresh(): Observable<string | null> {
		const refreshTok = this.refreshToken();
		if (!refreshTok) {
			return of(null);
		}

		return this.http.post<any>(`${this.apiUrl}/refresh`, { refresh_token: refreshTok }).pipe(
			tap(res => {
				if (res.access_token && res.refresh_token) {
					localStorage.setItem('access_token', res.access_token);
					localStorage.setItem('refresh_token', res.refresh_token);
					this.accessToken.set(res.access_token);
					this.refreshToken.set(res.refresh_token);
					this.setMustChangePassword(!!res.must_change_password);
				}
			}),
			map(res => res.access_token ?? null),
			catchError(() => {
				this.logout();
				return of(null);
			})
		);
	}

	getProfile(): Observable<any> {
		return this.http.get<any>(`${this.apiUrl}/me`);
	}

	getMyRoles(): Observable<any[]> {
		return this.http.get<any[]>(`${this.apiUrl}/me/roles`);
	}

	/** Requestable role catalogue for any signed-in user (GET /roles; the /admin/roles variant is admin-only). */
	listRequestableRoles(search?: string, limit?: number, offset?: number): Observable<any[]> {
		const params: Record<string, string> = {};
		if (search) params['q'] = search;
		if (limit !== undefined) params['limit'] = String(limit);
		if (offset !== undefined) params['offset'] = String(offset);
		return this.http.get<any[]>(`${this.apiUrl}/roles`, { params });
	}

	getMyPermissions(): Observable<any[]> {
		return this.http.get<any[]>(`${this.apiUrl}/me/permissions`);
	}

	updateProfile(profile: any): Observable<any> {
		return this.http.put<any>(`${this.apiUrl}/me`, profile);
	}

	changePassword(payload: any): Observable<any> {
		return this.http.put<any>(`${this.apiUrl}/me/password`, payload);
	}

	/** Returns the user directory — safe fields only (id, username, first_name, last_name). */
	listUsers(): Observable<UserSummary[]> {
		return this.http.get<UserSummary[]>(`${this.apiUrl}/users`);
	}

	/** Returns the detailed role list for any user by their numeric ID. */
	getUserRoles(userId: number): Observable<any[]> {
		return this.http.get<any[]>(`${this.apiUrl}/users/${userId}/roles`);
	}
}

