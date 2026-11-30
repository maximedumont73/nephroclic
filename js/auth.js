/**
 * AuthService — couche d'abstraction pour l'authentification.
 *
 * AUJOURD'HUI  : stockage local (localStorage + sessionStorage, prototype).
 * AVEC BACKEND : remplacer le corps de chaque méthode par un appel fetch()
 *                vers ton API — le reste du code (connexion.html, commencer.html)
 *                n'a pas besoin de changer.
 *
 * Point d'entrée API futur attendu :
 *   POST /api/register  { email, rpps, password }
 *   POST /api/login     { email, password }
 *   POST /api/logout
 *   GET  /api/session
 */

'use strict';

// ─── Utilitaire : hachage SHA-256 (Web Crypto API, natif dans tous les navigateurs) ───
async function _hashPassword(password) {
    const data   = new TextEncoder().encode(password);
    const buffer = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, '0')).join('');
}

// ─── Utilitaires localStorage (version locale uniquement) ───
function _getUsers() {
    try { return JSON.parse(localStorage.getItem('mrc_users') || '[]'); }
    catch { return []; }
}

function _saveUsers(users) {
    localStorage.setItem('mrc_users', JSON.stringify(users));
}

// ─────────────────────────────────────────────────────────────
//  AuthService
// ─────────────────────────────────────────────────────────────
const AuthService = {

    /**
     * Crée un compte.
     * Lève une Error avec un message lisible en cas de problème.
     *
     * BACKEND : remplacer par →
     *   const res = await fetch('/api/register', {
     *       method: 'POST',
     *       headers: { 'Content-Type': 'application/json' },
     *       body: JSON.stringify({ email, rpps, password })
     *   });
     *   if (!res.ok) throw new Error(await res.text());
     */
    async register(email, rpps, password) {
        const users = _getUsers();
        if (users.find(u => u.email === email)) {
            throw new Error('Un compte avec cette adresse e-mail existe déjà. Veuillez vous connecter.');
        }
        const hashed = await _hashPassword(password);
        users.push({ email, rpps, password: hashed, createdAt: new Date().toISOString() });
        _saveUsers(users);
        this._createSession(email);
    },

    /**
     * Connecte un utilisateur existant.
     * Lève une Error si les identifiants sont incorrects.
     *
     * BACKEND : remplacer par →
     *   const res = await fetch('/api/login', {
     *       method: 'POST',
     *       headers: { 'Content-Type': 'application/json' },
     *       body: JSON.stringify({ email, password }),
     *       credentials: 'include'   // nécessaire pour les cookies de session
     *   });
     *   if (!res.ok) throw new Error('Identifiants incorrects.');
     *   const { token } = await res.json();
     *   sessionStorage.setItem('mrc_token', token);
     */
    async login(email, password) {
        const hashed = await _hashPassword(password);
        const users  = _getUsers();
        const user   = users.find(u => u.email === email && u.password === hashed);
        if (!user) {
            throw new Error('Identifiants incorrects. Vérifiez votre adresse e-mail et votre mot de passe.');
        }
        this._createSession(email);
    },

    /**
     * Déconnecte l'utilisateur courant.
     *
     * BACKEND : ajouter →
     *   await fetch('/api/logout', { method: 'POST', credentials: 'include' });
     */
    logout() {
        sessionStorage.removeItem('mrc_session');
    },

    /**
     * Retourne la session courante { email, loggedIn, ts } ou null.
     *
     * BACKEND : remplacer par →
     *   const res = await fetch('/api/session', { credentials: 'include' });
     *   return res.ok ? res.json() : null;
     */
    getSession() {
        try {
            const s = JSON.parse(sessionStorage.getItem('mrc_session') || '{}');
            return s.loggedIn ? s : null;
        } catch {
            return null;
        }
    },

    /**
     * Vérifie que l'utilisateur est connecté.
     * Redirige vers connexion.html si ce n'est pas le cas.
     * À appeler en haut de chaque page protégée.
     */
    requireAuth() {
        if (!this.getSession()) {
            window.location.replace('connexion.html');
        }
    },

    // ─── Interne ───
    _createSession(email) {
        sessionStorage.setItem('mrc_session', JSON.stringify({
            email,
            loggedIn: true,
            ts: Date.now()
        }));
    }
};
