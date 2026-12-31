# Account recovery and linking

**Status: approved by the owner on 2026-12-31, with no waiting period. Recovery is implemented; identity linking is not.**

## Why
Someone who loses their only passkey is locked out today, and a careless way
back in is the easiest way to steal an account.

## Plain summary
Get back in with a second passkey or a saved recovery code. If both are gone,
the application checks who you are and sends a 24-hour link. An email alone is
never enough. Recovery ends old logins and tells the account owner.

## What Changes
- Requirements for `account-recovery` in workshop 16.

## Capabilities

### New Capabilities
- `account-recovery`: Account recovery and identity linking.

### Modified Capabilities
None.

## Impact
Specification only. Implementation and verification are tracked separately.
