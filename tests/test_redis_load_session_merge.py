"""RedisStorage.load_session userdata merge (navigator-auth FEAT-103 Module 9).

1.1.0 discarded the caller's `userdata` whenever Redis already held a payload
(`storages/redis.py` built SessionData from the stored data alone).
1.1.1 adds an opt-in merge; the default path is unchanged.
"""
import json
import pytest
import pytest_asyncio

from navigator_session.conf import SESSION_KEY
from navigator_session.storages import redis as redis_mod
from navigator_session.storages.redis import RedisStorage


class FakeRedis:
    """Minimal async Redis double backed by a dict."""

    store: dict = {}

    def __init__(self, connection_pool=None):  # same ctor shape as aioredis.Redis
        pass

    async def get(self, key):
        return self.store.get(key)

    async def delete(self, key):
        self.store.pop(key, None)
        return 1

    async def set(self, key, value, ex=None):
        self.store[key] = value
        return True


class FakeRequest(dict):
    remote = "127.0.0.1"
    path_qs = "/"
    path = "/"
    headers: dict = {}
    rel_url = "/"


@pytest.fixture
def storage(monkeypatch):
    FakeRedis.store = {}
    monkeypatch.setattr(redis_mod.aioredis, "Redis", FakeRedis)
    st = RedisStorage(max_age=60, secure=False)
    st._redis = object()
    return st


def _seed(session_id="sid-1", **extra):
    payload = {SESSION_KEY: "user-1", "auth_token": "OLD", **extra}
    FakeRedis.store[f"session:{session_id}"] = json.dumps(payload)
    return session_id


@pytest.mark.asyncio
class TestMissingIdentity:
    """A request without an identity never shares the "user:None" index."""

    async def test_anonymous_request_does_not_load_indexed_session(self, storage):
        FakeRedis.store["user:None"] = _seed()
        assert await storage.load_session(FakeRequest(), None, new=False) is None

    async def test_new_session_without_identity_writes_no_index(self, storage):
        session = await storage.new_session(FakeRequest(), {"name": "anon"})
        assert session.session_id
        assert not [key for key in FakeRedis.store if key.startswith("user:")]

    async def test_new_session_with_identity_still_writes_index(self, storage):
        session = await storage.new_session(FakeRequest({SESSION_KEY: "user-9"}), {})
        assert FakeRedis.store["user:user-9"] == session.session_id


@pytest.mark.asyncio
class TestLoadSessionMerge:
    async def test_load_session_merges_fresh_userdata(self, storage):
        sid = _seed()
        userdata = {"session_id": sid, SESSION_KEY: "user-1", "auth_token": "NEW"}
        session = await storage.load_session(
            FakeRequest(), userdata, merge_userdata=True
        )
        assert session["auth_token"] == "NEW"

    async def test_load_session_default_path_is_unchanged(self, storage):
        sid = _seed()
        userdata = {"session_id": sid, SESSION_KEY: "user-1", "auth_token": "NEW"}
        session = await storage.load_session(FakeRequest(), userdata)
        # 1.1.0 behaviour: the stored value wins, userdata is discarded.
        assert session["auth_token"] == "OLD"

    async def test_load_session_no_payload_still_seeds_new_session(
        self, storage, monkeypatch
    ):
        seen = []

        async def fake_new_session(request, data=None, response=None):
            seen.append(data)
            return "NEW-SESSION"

        monkeypatch.setattr(storage, "new_session", fake_new_session)
        userdata = {"session_id": "missing", SESSION_KEY: "user-1", "auth_token": "X"}
        for flag in (False, True):
            result = await storage.load_session(
                FakeRequest(), userdata, new=True, merge_userdata=flag
            )
            assert result == "NEW-SESSION"
        assert seen == [userdata, userdata]


@pytest_asyncio.fixture
async def live_storage(tmp_path):
    import asyncio
    import shutil
    import subprocess
    from redis.asyncio import ConnectionPool, Redis

    binary = shutil.which("redis-server")
    if binary is None:
        pytest.skip("redis-server required for transaction tests")
    socket = tmp_path / "r.sock"
    server = subprocess.Popen(
        [binary, "--port", "0", "--unixsocket", str(socket), "--save", "",
         "--appendonly", "no", "--dir", str(tmp_path)],
        stdout=subprocess.DEVNULL,
    )
    pool = ConnectionPool.from_url(f"unix://{socket}", decode_responses=True)
    try:
        for _ in range(100):
            if socket.exists():
                break
            await asyncio.sleep(.02)
        st = RedisStorage(max_age=60, use_cookies=True)
        st._redis = pool
        yield st, Redis(connection_pool=pool)
    finally:
        await pool.disconnect()
        server.terminate()
        server.wait(timeout=5)


@pytest.mark.asyncio
async def test_renewal_transaction_and_guarded_save(live_storage):
    import time
    from aiohttp import web
    from navigator_session.conf import SESSION_ID

    st, conn = live_storage
    req = FakeRequest({SESSION_KEY: "user"})
    stale = await st.new_session(req, {"vault": "original"})
    sid = stale.session_id
    key = f"session:{sid}"
    index = "user:user"
    before = json.loads(await conn.get(key))
    calls = []

    async def accept(pipe, row):
        calls.append(row)
        if len(calls) == 1:
            await conn.set(key, json.dumps({**row, "concurrent": True}), ex=60)
        return lambda transaction: transaction.set("rotated", "yes")

    async def decline(pipe, row):
        return False

    deadline = time.time() + 40
    assert not await st.renew_session(sid, "user", deadline=deadline, prepare=decline)
    assert await st.renew_session(sid, "user", deadline=deadline, prepare=accept)
    assert len(calls) == 2
    assert await conn.get("rotated") == "yes"
    assert await st.save_session(req, None, stale) is False
    for _ in range(2):
        row = json.loads(await conn.get(key))
        assert row["created"] == before["created"]
        assert row["vault"] == "original" and row["concurrent"]
        assert row["renewal_expires_at"] == deadline
        # Simulate the original login window having elapsed.
        row["created"] = before["created"] - 120
        await conn.set(key, json.dumps(row), keepttl=True)
        response = web.Response()
        session = await st.load_session(req, {SESSION_ID: sid, "renewal_expires_at": 1},
                                        response=response, merge_userdata=True)
        assert session["renewal_expires_at"] == deadline
        assert session["vault"] == "original"
        session["updated"] = True
        await st.save_session(req, response, session)
        ttl = await conn.ttl(key)
        assert abs(ttl - await conn.ttl(index)) <= 2
        assert abs(ttl - int(response.cookies[st.cookie_name]["max-age"])) <= 1
        assert json.loads(await conn.get(key))["updated"]
        deadline = time.time() + 45
        assert await st.renew_session(sid, "user", deadline=deadline, prepare=accept)
        before["created"] = row["created"]
    await conn.delete(key)
    assert await st.save_session(req, None, session) is False
    assert not await st.renew_session(sid, "user", deadline=deadline, prepare=accept)
    assert await conn.get(key) is None


@pytest.mark.asyncio
async def test_identity_change_during_prepare(live_storage):
    import time

    st, conn = live_storage
    req = FakeRequest({SESSION_KEY: "user"})
    original = await st.new_session(req, {"login_generation": "g"})
    sid = original.session_id
    key = f"session:{sid}"
    raw = await conn.get(key)

    async def replaced(pipe, row):
        await conn.set("user:user", "different-login", ex=60)
        return lambda transaction: transaction.set("successor", "yes")

    assert not await st.renew_session(sid, "user", deadline=time.time()+40, prepare=replaced)
    assert await conn.get(key) == raw
    assert await conn.get("successor") is None
    assert await st.save_session(req, None, original) is False
