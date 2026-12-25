#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
# details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""Admin portal authentication: password hashing, sessions, login."""

import contextlib
import hashlib
import hmac
import os
import secrets
import threading
import time
import logging
from dataclasses import dataclass

logger = logging.getLogger("zabbix_mcp.admin")


def hash_password(password: str) -> str:
    """Hash a password with scrypt. Returns 'scrypt:n:r:p$salt_hex$hash_hex'.

    scrypt parameters follow OWASP 2024 recommendations: N=131072, r=8,
    p=1. Older hashes with N=16384 from pre-v1.21 installs still verify
    correctly (the N value is stored in the hash), so existing admin
    users keep working without a forced password reset.
    """
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode(), salt=salt, n=131072, r=8, p=1, dklen=32, maxmem=1024 * 1024 * 256,
    )
    salt_hex = salt.hex()
    hash_hex = derived.hex()
    return f"scrypt:131072:8:1${salt_hex}${hash_hex}"


_DUMMY_HASH: str | None = None


def verify_password_timed(password: str, stored_hash: str | None) -> bool:
    """``verify_password`` that takes as long for a user that does not exist: without a
    stored hash it checks against a throwaway one and answers False. A login that
    skipped scrypt for an unknown name told which names exist (10 ms against 380 ms)."""
    global _DUMMY_HASH
    if stored_hash:
        return verify_password(password, stored_hash)
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    verify_password(password, _DUMMY_HASH)
    return False


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash. Constant-time comparison."""
    try:
        params_part, salt_hex, hash_hex = stored_hash.split("$")
    except ValueError:
        logger.warning("Invalid stored hash format")
        return False

    # Parse "scrypt:n:r:p"
    try:
        parts = params_part.split(":")
        if parts[0] != "scrypt" or len(parts) != 4:
            logger.warning("Invalid scrypt parameter format")
            return False
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
    except (ValueError, IndexError):
        logger.warning("Failed to parse scrypt parameters")
        return False

    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        logger.warning("Invalid hex in stored hash")
        return False

    try:
        # maxmem must grow with N; OWASP 2024's N=131072 needs ~128 MB.
        # Cap at 256 MB to accommodate any future uplift without opening
        # the door to a DoS via attacker-chosen N.
        derived = hashlib.scrypt(
            password.encode(), salt=salt, n=n, r=r, p=p, dklen=len(expected),
            maxmem=1024 * 1024 * 256,
        )
    except (ValueError, OverflowError) as exc:
        logger.warning("scrypt computation failed: %s", exc)
        return False

    return hmac.compare_digest(derived, expected)


def generate_password(length: int = 16) -> str:
    """Generate a random password for initial setup."""
    import string

    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


PORTAL_ROLES = ("admin", "operator", "viewer")


def portal_role(value: object) -> str:
    """The role a session is given for what config.toml says: the value itself
    when it is one of the three roles, ``viewer`` for anything else.

    The portal only ever writes the three, but the file is also edited by
    hand, and a role spelled ``Viewer`` or ``readonly`` was no role the
    handlers knew: the ones that refused only ``viewer`` let it create and
    regenerate tokens and write report templates. Nothing is guessed from a
    misspelling (``Admin`` is not an admin): the least role is the safe one.
    """
    role = str(value) if value is not None else ""
    return role if role in PORTAL_ROLES else "viewer"


@dataclass
class Session:
    """Admin portal session."""

    user: str
    role: str
    token: str
    created_at: float
    expires_at: float
    ip: str  # Stored for audit/logging, not validated (users may change IP during session)
    csrf_token: str = ""  # Per-session CSRF token; rotated with the session
    # sha256 of the password hash the user logged in with: a password changed since
    # (by an admin, after a compromise) ends the session
    password_fingerprint: str = ""


def password_fingerprint(password_hash: str) -> str:
    return hashlib.sha256(str(password_hash or "").encode("utf-8")).hexdigest()


_USERS_CACHE: dict[str, tuple[tuple[int, int, int], dict]] = {}
_USERS_LOCK = threading.Lock()


def portal_users(config_path: str | None) -> dict | None:
    """[admin.users.*] as config.toml has it now (cached while the file is unchanged).
    None when the file cannot be read; {} when there is no config file at all."""
    if not config_path:
        return {}
    try:
        stat = os.stat(config_path)
        # nanoseconds and inode too: a password change keeps the size, and a coarse clock
        # could keep the old mtime (cf. #80)
        key = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
        with _USERS_LOCK:
            cached = _USERS_CACHE.get(config_path)
            if cached and cached[0] == key:
                return cached[1]
        try:
            import tomllib
        except ImportError:  # Python 3.10
            import tomli as tomllib  # type: ignore[no-redef]
        with open(config_path, "rb") as fh:
            data = tomllib.load(fh)
        users = {str(k): dict(v) for k, v in ((data.get("admin") or {}).get("users") or {}).items()}
        with _USERS_LOCK:
            _USERS_CACHE[config_path] = (key, users)
        return users
    except Exception:  # noqa: BLE001 - unreadable config: unknown, not "nobody"
        logger.exception("Could not read [admin.users] from %s", config_path)
        return None


def current_password_fingerprint(config_path: str | None, username: str) -> str | None:
    """The fingerprint of *username*'s password hash as config.toml has it now."""
    users = portal_users(config_path) or {}
    user = users.get(username)
    return password_fingerprint(user.get("password_hash", "")) if user else None


def user_still_valid(config_path: str | None, username: str, role: str | None,
                     fingerprint: str | None = None) -> bool:
    """Whether *username* still exists with *role* (and, when given, the same password).
    A user deleted, demoted or promoted, or whose password was changed, is not."""
    if not config_path:
        return True   # no config file (tests, stdio): no portal users to check against
    users = portal_users(config_path)
    if users is None:
        return False  # the file could not be read: nobody is vouched for (logged above)
    user = users.get(username)
    from zabbix_mcp.config import user_disabled
    if user is None or user_disabled(user):
        return False
    # compared as the roles they count as: a session holds portal_role() of the value
    if role is not None and portal_role(user.get("role", "viewer")) != portal_role(role):
        return False
    if fingerprint and password_fingerprint(user.get("password_hash", "")) != fingerprint:
        return False
    return True


class SessionManager:
    """In-memory session store for admin portal."""

    SESSION_DURATION = 8 * 3600  # 8 hours

    def __init__(self, signing_key: str) -> None:
        self._sessions: dict[str, Session] = {}
        self._signing_key = signing_key
        self._lock = threading.RLock()

    def destroy_user_sessions(self, user: str, keep: str | None = None) -> int:
        """End every session of *user* (but the token *keep*). Returns how many."""
        with self._lock:
            gone = [t for t, s in self._sessions.items() if s.user == user and t != keep]
            for token in gone:
                del self._sessions[token]
        if gone:
            logger.info("Ended %d session(s) of user '%s'", len(gone), user)
        return len(gone)

    def create_session(self, user: str, role: str, ip: str, password_fingerprint: str = "") -> str:
        """Create a new session, return session token."""
        with self._lock:
            self._cleanup_expired_unlocked()

            token = secrets.token_urlsafe(48)
            csrf_token = secrets.token_urlsafe(32)
            now = time.time()
            session = Session(
                user=user,
                role=portal_role(role),
                token=token,
                created_at=now,
                expires_at=now + self.SESSION_DURATION,
                ip=ip,
                csrf_token=csrf_token,
                password_fingerprint=password_fingerprint,
            )
            self._sessions[token] = session
            logger.info("Created session for user '%s' from %s", user, ip)
            return token

    def validate_session(self, token: str) -> Session | None:
        """Validate a session token. Returns Session if valid."""
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None

            if time.time() > session.expires_at:
                del self._sessions[token]
                return None

            return session

    def destroy_session(self, token: str) -> None:
        """Logout - remove session."""
        with self._lock:
            session = self._sessions.pop(token, None)
            if session is not None:
                logger.info("Destroyed session for user '%s'", session.user)

    def cleanup_expired(self) -> None:
        """Remove expired sessions (public entry — acquires lock)."""
        with self._lock:
            self._cleanup_expired_unlocked()

    def _cleanup_expired_unlocked(self) -> None:
        """Remove expired sessions (caller must hold self._lock)."""
        now = time.time()
        expired = [
            token for token, session in self._sessions.items()
            if now > session.expires_at
        ]
        for token in expired:
            del self._sessions[token]
        if expired:
            logger.debug("Cleaned up %d expired sessions", len(expired))


# Failed sign-ins against one account from all addresses together, within
# LoginRateLimiter.WINDOW. A hundred times what one address gets: an account
# that a whole team shares, where a few people mistype every minute, stays far
# below it, and a caller who changes address for every guess is held to it.
MAX_ACCOUNT_ATTEMPTS = 500
# An account name is counted by its first characters (it is text from a form),
# and the accounts counted are swept of the idle ones above this many.
ACCOUNT_KEY_LENGTH = 64
MAX_ACCOUNTS_REMEMBERED = 500


class _Attempt(float):
    """The time of one failed attempt, with the account it was for."""

    __slots__ = ("account",)

    def __new__(cls, when: float, account: str = "") -> "_Attempt":
        attempt = super().__new__(cls, when)
        attempt.account = account
        return attempt


class LoginRateLimiter:
    """Brute-force protection: sliding-window attempt counter per IP.

    Unlike a lockout-that-resets scheme, we keep every failed-attempt
    timestamp inside the WINDOW. Paced attacks (1 attempt every LOCKOUT+1
    seconds) cannot bypass the counter - once MAX_ATTEMPTS failures
    accumulate inside WINDOW, further attempts are blocked until the
    oldest one falls out of the window.
    """

    MAX_ATTEMPTS = 5
    WINDOW = 300  # 5 minutes rolling window
    #: password checks of one address that may run at the same moment
    MAX_IN_FLIGHT = 50

    def __init__(self) -> None:
        self._attempts: dict[str, list[float]] = {}
        # account name -> failed attempts against it, whatever the address
        self._account_attempts: dict[str, list[float]] = {}
        # address -> password checks that run at the moment (see checking())
        self._in_flight: dict[str, int] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _account_key(account: str | None) -> str:
        # as typed, but bounded: this is text from a login form
        return str(account or "").strip()[:ACCOUNT_KEY_LENGTH]

    def _purge(self, ip: str, now: float) -> list[float]:
        """Return attempts for ip within WINDOW (may mutate in-place)."""
        attempts = [t for t in self._attempts.get(ip, []) if now - t < self.WINDOW]
        if attempts:
            self._attempts[ip] = attempts
        else:
            self._attempts.pop(ip, None)
        return attempts

    def check(self, ip: str, account: str | None = None) -> bool:
        """Returns True if the IP is allowed to attempt login - and, when
        *account* is given, that account has not been guessed at too often."""
        with self._lock:
            now = time.time()
            attempts = self._purge(ip, now)
            if len(attempts) >= self.MAX_ATTEMPTS:
                return False
            # The password is checked off the event loop, and requests sent at
            # the same moment all pass a count of the answered ones: without a
            # bound on those that run, one burst was any number of guesses.
            # People behind one address (an office, a proxy that is not in
            # trusted_proxies) do sign in at the same moment, so the bound is
            # far above MAX_ATTEMPTS.
            if self._in_flight.get(ip, 0) >= self.MAX_IN_FLIGHT:
                return False
            key = self._account_key(account)
            if not key:
                return True
            against = [t for t in self._account_attempts.get(key, []) if now - t < self.WINDOW]
            return len(against) < MAX_ACCOUNT_ATTEMPTS

    @contextlib.contextmanager
    def checking(self, ip: str):
        """Around the password check of one sign-in from *ip*: entered right
        after :meth:`check` said yes (no ``await`` between the two), left once
        the answer is there, before the attempt is recorded or reset."""
        with self._lock:
            self._in_flight[ip] = self._in_flight.get(ip, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                left = self._in_flight.get(ip, 0) - 1
                if left > 0:
                    self._in_flight[ip] = left
                else:
                    self._in_flight.pop(ip, None)

    def record_attempt(self, ip: str, account: str | None = None) -> None:
        """Record a failed login attempt, against *account* when it is given."""
        with self._lock:
            now = time.time()
            attempts = self._purge(ip, now)
            key = self._account_key(account)
            attempts.append(_Attempt(now, key))
            self._attempts[ip] = attempts
            # Periodic cleanup: remove stale IPs to prevent memory leak
            if len(self._attempts) > 500:
                stale = [k for k, v in self._attempts.items() if not v or now - v[-1] > self.WINDOW]
                for k in stale:
                    del self._attempts[k]
            if key:
                against = [t for t in self._account_attempts.get(key, []) if now - t < self.WINDOW]
                against.append(now)
                self._account_attempts[key] = against
                if len(self._account_attempts) > MAX_ACCOUNTS_REMEMBERED:
                    for k in [k for k, v in self._account_attempts.items() if not v or now - v[-1] > self.WINDOW]:
                        del self._account_attempts[k]

    def reset(self, ip: str, account: str | None = None) -> None:
        """Reset attempts after successful login.

        With *account*, only the failures against that account are forgotten:
        the ones this address made, and the count kept for the account. The
        guesses the address made at other accounts stay. Without it, signing
        in with an account of one's own between the guesses at another one
        cleared the count every time.
        """
        with self._lock:
            key = self._account_key(account)
            if not key:
                self._attempts.pop(ip, None)
                return
            kept = [t for t in self._attempts.get(ip, []) if getattr(t, "account", "") != key]
            if kept:
                self._attempts[ip] = kept
            else:
                self._attempts.pop(ip, None)
            self._account_attempts.pop(key, None)
