# -*- coding: utf-8 -*-

""" Replay protection helpers for SAML Assertions. """

import threading

from onelogin.saml2.utils import OneLogin_Saml2_Utils


class OneLogin_Saml2_ReplayStore(object):
    """
    Interface for an assertion replay store.

    Implementations must make ``consume`` atomic. This allows applications to
    share a database or cache-backed store between worker processes.
    """

    def consume(self, assertion_id, expires_at):
        """
        Mark an assertion as consumed.

        :param assertion_id: The assertion ID.
        :type assertion_id: string

        :param expires_at: Unix timestamp after which the record may be removed.
        :type expires_at: float

        :returns: True when the assertion was consumed, False when it had
            already been consumed.
        :rtype: bool
        """
        raise NotImplementedError()


class OneLogin_Saml2_InMemoryReplayStore(OneLogin_Saml2_ReplayStore):
    """
    Thread-safe, process-local assertion replay store.

    This protects a single process. Applications running multiple workers
    should provide a shared implementation of ``OneLogin_Saml2_ReplayStore``.
    """

    def __init__(self):
        self._used_assertion_ids = {}
        self._lock = threading.RLock()

    @property
    def used_assertion_ids(self):
        """Returns a copy of the assertion IDs and their expiration times."""
        with self._lock:
            return dict(self._used_assertion_ids)

    def is_used(self, assertion_id, now=None):
        """
        Checks whether an unexpired assertion ID has already been consumed.

        :param assertion_id: The assertion ID.
        :type assertion_id: string

        :param now: Optional Unix timestamp used for expiration checks.
        :type now: float

        :returns: True when the assertion was already consumed.
        :rtype: bool
        """
        if now is None:
            now = OneLogin_Saml2_Utils.now()
        with self._lock:
            self._clear_expired(now)
            return assertion_id in self._used_assertion_ids

    def consume(self, assertion_id, expires_at, now=None):
        """
        Atomically consumes an assertion ID.

        :param assertion_id: The assertion ID.
        :type assertion_id: string

        :param expires_at: Unix timestamp after which the record may be removed.
        :type expires_at: float

        :param now: Optional Unix timestamp used for expiration checks.
        :type now: float

        :returns: True when the assertion was consumed, False when it had
            already been consumed.
        :rtype: bool
        """
        if now is None:
            now = OneLogin_Saml2_Utils.now()
        with self._lock:
            self._clear_expired(now)
            if assertion_id in self._used_assertion_ids:
                return False
            self._used_assertion_ids[assertion_id] = expires_at
            return True

    def clear_expired(self, now=None):
        """
        Removes expired assertion IDs.

        :param now: Optional Unix timestamp used for expiration checks.
        :type now: float
        """
        if now is None:
            now = OneLogin_Saml2_Utils.now()
        with self._lock:
            self._clear_expired(now)

    def clear(self):
        """Removes all replay records."""
        with self._lock:
            self._used_assertion_ids.clear()

    def _clear_expired(self, now):
        expired = [assertion_id for assertion_id, expires_at in self._used_assertion_ids.items() if expires_at <= now]
        for assertion_id in expired:
            del self._used_assertion_ids[assertion_id]
