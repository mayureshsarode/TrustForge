// Sign-in state, and the scans made in this browser tab. Guest scans live only in sessionStorage.
const TOKEN = 'tf_token';
const RECENT = 'tf_recent';

export const signedIn = () => Boolean(localStorage.getItem(TOKEN));
export const getToken = () => localStorage.getItem(TOKEN);

export function saveLogin(token: string, user: unknown) {
    localStorage.setItem(TOKEN, token);
    localStorage.setItem('tf_user', JSON.stringify(user));
}

export function signOut() {
    localStorage.removeItem(TOKEN);
    localStorage.removeItem('tf_user');
    sessionStorage.removeItem(RECENT);
}

export interface RecentScan { id: string; time: string; preview: string; result: any }

export function recentScans(): RecentScan[] {
    try {
        return JSON.parse(sessionStorage.getItem(RECENT) || '[]');
    } catch {
        return [];
    }
}

export function rememberScan(scan: RecentScan) {
    try {
        sessionStorage.setItem(RECENT, JSON.stringify([scan, ...recentScans().filter(s => s.id !== scan.id)].slice(0, 20)));
    } catch { /* storage full or blocked: history is a convenience only */ }
}
