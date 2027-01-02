import { Injectable, inject, signal, computed } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Router } from '@angular/router';
import { Observable, tap, catchError, of, map, firstValueFrom } from 'rxjs';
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

export interface MFAOptions {
	totp_code?: string;
	recovery_code?: string;
}

export interface PasskeyCredential {
	id: string;
	name: string;
	sign_count: number;
	created_at: string;
	last_used_at?: string;
}

function base64UrlToUint8Array(value: string): Uint8Array<ArrayBuffer> {
	const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
	const raw = atob(padded);
	const buffer = new ArrayBuffer(raw.length);
	const bytes = new Uint8Array(buffer);
	for (let i = 0; i < raw.length; i++) {
		bytes[i] = raw.charCodeAt(i);
	}
	return bytes;
}

function arrayBufferToBase64Url(buffer: ArrayBuffer): string {
	const bytes = new Uint8Array(buffer);
	let binary = '';
	for (let i = 0; i < bytes.byteLength; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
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

	private storeSessionTokens(res: any): void {
		if (res?.access_token && res?.refresh_token) {
			localStorage.setItem('access_token', res.access_token);
			localStorage.setItem('refresh_token', res.refresh_token);
			this.accessToken.set(res.access_token);
			this.refreshToken.set(res.refresh_token);
			this.setMustChangePassword(!!res.must_change_password);
		}
	}

	login(username: string, password: string, mfa?: MFAOptions): Observable<any> {
		const payload: Record<string, string> = { username, password };
		if (mfa?.totp_code) payload['totp_code'] = mfa.totp_code;
		if (mfa?.recovery_code) payload['recovery_code'] = mfa.recovery_code;
		return this.http.post<any>(`${this.apiUrl}/login`, payload).pipe(
			tap(res => this.storeSessionTokens(res))
		);
	}

	/**
	 * Completes a hosted OIDC /authorize request (Phase 3 SSO). Does not store
	 * tokens in localStorage; the OP sets an HttpOnly IdP session cookie and
	 * returns the RP callback redirect_uri carrying the single-use code.
	 */
	completeAuthorize(authRequestId: string, username: string, password: string, mfa?: MFAOptions): Observable<{ redirect_uri: string }> {
		const payload: Record<string, string> = { auth_request_id: authRequestId, username, password };
		if (mfa?.totp_code) payload['totp_code'] = mfa.totp_code;
		if (mfa?.recovery_code) payload['recovery_code'] = mfa.recovery_code;
		return this.http.post<{ redirect_uri: string }>(
			`${this.apiUrl}/oauth/authorize/complete`,
			payload,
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

	// --- TOTP MFA (Phase 4 WP3) ---

	enrollTOTP(): Observable<{ secret: string; otpauth_uri: string }> {
		return this.http.post<{ secret: string; otpauth_uri: string }>(`${this.apiUrl}/me/mfa/totp/enroll`, {});
	}

	verifyTOTP(code: string): Observable<{ enabled: boolean; recovery_codes: string[] }> {
		return this.http.post<{ enabled: boolean; recovery_codes: string[] }>(`${this.apiUrl}/me/mfa/totp/verify`, { code });
	}

	disableTOTP(payload: { code?: string; recovery_code?: string }): Observable<{ enabled: boolean }> {
		return this.http.delete<{ enabled: boolean }>(`${this.apiUrl}/me/mfa/totp`, { body: payload });
	}

	// --- Passkeys / WebAuthn (Phase 5 WP3) ---

	listPasskeys(): Observable<PasskeyCredential[]> {
		return this.http.get<PasskeyCredential[]>(`${this.apiUrl}/me/mfa/passkeys`);
	}

	deletePasskey(id: string): Observable<{ status: string }> {
		return this.http.delete<{ status: string }>(`${this.apiUrl}/me/mfa/passkeys/${encodeURIComponent(id)}`);
	}

	async registerPasskey(name: string): Promise<{ id: string; name: string }> {
		const begin = await firstValueFrom(
			this.http.post<{ session_id: string; options: { publicKey: any } }>(`${this.apiUrl}/me/mfa/passkeys/register/begin`, {})
		);
		const pk = begin.options.publicKey;
		const publicKey: PublicKeyCredentialCreationOptions = {
			...pk,
			challenge: base64UrlToUint8Array(pk.challenge),
			user: {
				...pk.user,
				id: base64UrlToUint8Array(pk.user.id)
			},
			excludeCredentials: (pk.excludeCredentials || []).map((c: any) => ({
				...c,
				id: base64UrlToUint8Array(c.id)
			}))
		};
		const created = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
		if (!created) {
			throw new Error('Passkey creation was cancelled.');
		}
		const response = created.response as AuthenticatorAttestationResponse;
		const credential = {
			id: created.id,
			rawId: arrayBufferToBase64Url(created.rawId),
			type: created.type,
			response: {
				attestationObject: arrayBufferToBase64Url(response.attestationObject),
				clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON)
			}
		};
		return await firstValueFrom(
			this.http.post<{ id: string; name: string }>(`${this.apiUrl}/me/mfa/passkeys/register/finish`, {
				session_id: begin.session_id,
				name: name || 'Passkey',
				credential
			})
		);
	}

	async loginWithPasskey(username: string): Promise<any> {
		const begin = await firstValueFrom(
			this.http.post<{ session_id: string; options: { publicKey: any } }>(`${this.apiUrl}/login/passkey/begin`, { username })
		);
		const pk = begin.options.publicKey;
		const publicKey: PublicKeyCredentialRequestOptions = {
			...pk,
			challenge: base64UrlToUint8Array(pk.challenge),
			allowCredentials: (pk.allowCredentials || []).map((c: any) => ({
				...c,
				id: base64UrlToUint8Array(c.id)
			}))
		};
		const assertion = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
		if (!assertion) {
			throw new Error('Passkey sign-in was cancelled.');
		}
		const response = assertion.response as AuthenticatorAssertionResponse;
		const credential = {
			id: assertion.id,
			rawId: arrayBufferToBase64Url(assertion.rawId),
			type: assertion.type,
			response: {
				authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
				clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
				signature: arrayBufferToBase64Url(response.signature),
				userHandle: response.userHandle ? arrayBufferToBase64Url(response.userHandle) : null
			}
		};
		const res = await firstValueFrom(
			this.http.post<any>(`${this.apiUrl}/login/passkey/finish`, {
				session_id: begin.session_id,
				credential
			})
		);
		this.storeSessionTokens(res);
		return res;
	}
}

