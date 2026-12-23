1.2.1 (2026-12-24)
==================

- **Fix: a request without an identity could load another user's session.**
  ``RedisStorage.new_session`` indexed a session created without an identity
  under the literal key ``user:None``, and ``load_session`` looked that key up
  for any request that carried neither a session id nor an identity. Once one
  such session existed, an anonymous request was handed it. A missing identity
  is no longer looked up (``get_session_id`` returns ``None``) and no index is
  written for it. Sessions created with an identity are unchanged; a session
  without one is still stored and reachable by its session id.

1.1.3 (2026-11-12)
==================

- **Fix: a session was never saved when the handler raised an
  ``HTTPException``.** ``session_middleware`` re-raised the exception straight
  out of its ``except`` block, so neither its ``save_session`` call nor the
  trailing re-raise meant to follow it ever ran. A handler that created or
  changed the session and then *raised* its response (typically the redirect
  ending a login) sent it without the session cookie, and the session changes
  were not stored. The raised exception is now treated as the response: the
  changed session is saved onto it (cookie included) and it is re-raised.
  Returned responses are unchanged. Non-HTTP exceptions still propagate
  without saving.
- **Fix: ``session.is_changed = False`` did not reset the flag.**
  ``SessionData.__setattr__`` stored it as an ``is_changed`` session-data key
  and left the session marked changed, which is what ``session_middleware``
  did after every save. ``is_changed`` now goes to its property setter.

1.1.2 (2026-11-11)
==================

- **Fix: vault writes on asyncdb pools crashed or failed silently.**
  ``acquire_connection`` handed out the asyncdb ``pg`` driver itself, whose
  ``transaction()`` starts on await and whose ``execute()`` never raises. As a
  result ``PostgresTarget.transaction()`` (and so ``rotate_master_key`` /
  ``migrate_v1_to_v2``) failed with ``'coroutine' object has no attribute
  'start'``, and a rejected or row-less write, including ``SessionVault.set()``
  and ``delete()``, reported success. ``acquire_connection`` now yields the
  native asyncpg connection behind an asyncdb driver (new
  ``navigator_session.vault.targets.postgres.native_connection``) and refuses an
  asyncdb-style connection that has none. Callers on asyncdb pools now get
  exceptions for database errors instead of silent success. asyncpg pools are
  unaffected.

1.1.0 (2026-09-25)
==================

- **Fix: session cookie was named ``csrf_secure`` and never got the
  ``Secure`` attribute.** ``SESSION_COOKIE_SECURE`` was misused as the
  cookie *name* (its fallback value, the string ``'csrf_secure'``), while
  the actual ``secure`` flag defaulted to ``None`` in ``RedisStorage`` —
  which aiohttp treats as "omit the ``Secure`` attribute entirely",
  regardless of HTTPS. ``SESSION_COOKIE_SECURE`` is now a proper boolean
  (default ``True``); the cookie name comes from the existing
  ``SESSION_NAME`` setting via a new ``name`` constructor parameter on
  ``AbstractStorage``. Existing deployments relying on the ``csrf_secure``
  cookie name, or running without HTTPS, must review their
  ``SESSION_COOKIE_SECURE`` setting.

1.0.0 (2026-09-16)
==================

BREAKING: Session Vault envelope v2 (FEAT-099). Vault data written by 0.10.x
cannot be read by this release and must be migrated offline with the new
``navigator-vault`` CLI; see ``docs/vault/migration-runbook.md``.

- Session-layer keys are derived from a master key **and** the session id, so
  Redis contents plus a session cookie no longer decrypt anything.
- Every ciphertext is bound through AEAD associated data to its purpose, row
  and field: a blob moved between users, rows or columns fails authentication.
- The envelope records format version, algorithm id and key id, so changing
  ``VAULT_CIPHER_BACKEND`` no longer makes existing data unreadable.
- Redis key names and the ``user_vault_audit.session_id`` column store HMACs
  instead of raw session ids; vault key names may now contain ``:``.
- New ``KeyRing``, ``VaultContext``, ``seal``/``open_sealed`` API; the v1
  ``encrypt_for_db``/``decrypt_for_db``/``encrypt_for_session``/
  ``decrypt_for_session`` helpers were removed.
- Protected targets are registered through the ``navigator_session.vault_targets``
  entry-point group and drive rotation, migration and backups.
- ``rotate_master_key(targets, old, new, keyring)`` re-seals every registered
  target; ``SessionVault.set()`` returns metadata and ``list_metadata()`` was
  added.
- New ``navigator-vault`` CLI: ``migrate`` (dry-run/run with mandatory backup,
  resumable, optional quarantine), ``verify``, ``restore``, ``rotate``,
  ``purge-redis`` and ``list-targets``.
- New ``VAULT_NAMING_KEY_ID`` setting (defaults to the lowest key id).

0.0.5 (2022-08-02)
==================

- Removing dependency of navigator.conf

0.0.3 (2022-08-02)
==================

- Code migrated from Navigator API
- Added basic support for Cookie Storage
- Migrated Redis storage to aioredis > 2.x

0.0.1 (2022-08-02)
==================

- First public release
