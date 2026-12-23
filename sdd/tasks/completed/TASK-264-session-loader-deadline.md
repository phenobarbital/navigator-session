# TASK-264: Honor the persisted renewal deadline in SessionData

**Feature**: FEAT-126 - BasicAuth token renewal and sliding sessions
**Spec**: navigator-auth `sdd/specs/refresh-token-session-extension-basicauth.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

Implement the loader rule in the companion navigator-session feature checkout. Keep created immutable for audit and preserve legacy age behavior. Independent loader and clock tests in navigator-session.

## Scope

**Ladder**: R7 · M1 Session persistence · reuses existing age check and Redis codec (§6) · loader rule, transaction and guarded save · goals 2–3 · est. 100 non-test LOC across M1.

Implement the loader rule in the companion navigator-session feature checkout. Keep created immutable for audit and preserve legacy age behavior.

All paths are relative to navigator-session. Return the upstream release and commit to the FEAT-126 consumer.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_session/data.py` | MODIFY | In SessionData.__init__, when renewal_expires_at is present accept only a finite valid Unix-seconds deadline from storage |
| `tests/test_session_data.py` | MODIFY | Extend TestSessionInitialization with controlled UTC times across two renewals, a live key after the original window, equality, invalid values including bool/nonfinite, and an unrenewed control. |

## Codebase Contract

### Verified Imports

- `from navigator_session.data import SessionData` — tests/test_session_data.py:16

### Existing Signatures to Use

navigator_session/data.py:77 (SessionData.__init__)

```python
    def __init__(
        self,
        *args,
        data: Optional[Mapping[str, Any]] = None,
        new: bool = False,
        id: Optional[str] = None,
        identity: Optional[Any] = None,
        max_age: Optional[int] = None
    ) -> None:
```


### Does NOT Exist

No persisted renewal_expires_at rule exists at the verified constructor.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_session/data.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_session_data.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_session/data.py#SessionData.__init__"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. In SessionData.__init__, when renewal_expires_at is present accept only a finite valid Unix-seconds deadline from storage. At equality, in the past or on invalid input, discard authenticated data. Otherwise retain all stored fields and original created. Missing field follows the current age comparison, including its legacy boundary.
2. Extend TestSessionInitialization with controlled UTC times across two renewals, a live key after the original window, equality, invalid values including bool/nonfinite, and an unrenewed control.

### `navigator_session/data.py` (MODIFY)

Verified anchor at navigator_session/data.py:99. Occurrences: 1.

```text
created = data.get('created', None) if data else None
```

In SessionData.__init__, when renewal_expires_at is present accept only a finite valid Unix-seconds deadline from storage. At equality, in the past or on invalid input, discard authenticated data. Otherwise retain all stored fields and original created. Missing field follows the current age comparison, including its legacy boundary.

### `tests/test_session_data.py` (MODIFY)

Verified anchor at tests/test_session_data.py:56. Occurrences: 1.

```text
class TestSessionInitialization:
```

Extend TestSessionInitialization with controlled UTC times across two renewals, a live key after the original window, equality, invalid values including bool/nonfinite, and an unrenewed control.

### FILL IN checklist

- [x] After the original window a valid renewed row retains its user, vault and original created.
- [x] Legacy and malformed rows follow the distinct contracts above.

## Acceptance Criteria

- [x] After the original window a valid renewed row retains its user, vault and original created.
- [x] Legacy and malformed rows follow the distinct contracts above.

## Validation Commands

- `pytest tests/test_session_data.py`

## Test Specification

This upstream test is an explicit navigator-session gate in §4 of the approved spec. The cached navigator-auth contract contains only auth test operands. Run the companion suite from the paired layout above, or strip the  prefix when executing from the companion root. Record the separate upstream result alongside the auth gate. After the original window a valid renewed row retains its user, vault and original created. Legacy and malformed rows follow the distinct contracts above.

## Agent Instructions

Record the exact command, repository revision and result in completion evidence.

## Completion Note

Implemented on the 1.1.4 base. Validated with pytest tests/ using a private Redis 7 server for the transaction tests.
