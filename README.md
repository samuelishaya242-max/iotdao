IoTDAO is a simple, on-chain governance system in Clarity that manages trust for registered IoT devices. DAO members can list devices, adjust trust scores, quarantine or un-quarantine devices, update metadata, and manage membership via proposals and on-chain voting.

## Goals
- Establish transparent, tamper-evident trust scores for devices.
- Let DAO members propose actions and vote to approve them.
- Keep the implementation simple: no tokens, no traits, no cross-contract calls.

## Core Concepts
- Device: Identified by a `uint` device-id, owned by a principal, with metadata and a trust score in range `[0, 100]`.
- Member: Principal with permission to open proposals and vote.
- Proposal: Timeboxed governance item containing an action to execute on success.

## Governance Parameters
- Voting period (in blocks)
- Minimum quorum (absolute voter count)
- Approval threshold (percentage of votes that must be `for`)
- Proposal deposit (to deter spam; refunded on success)

## Actions Supported
- Register a new device
- Adjust trust score (bounded)
- Quarantine / un-quarantine device
- Update device metadata
- Add / remove DAO members

## High-Level Flow
1. A member opens a proposal specifying an action and parameters.
2. Members vote `for` or `against` during the voting window.
3. Anyone can finalize after the end block. If quorum and threshold are met, the action is executed.
4. Proposal deposit is refunded on success.

## Development
- Contract file: `contracts/iotdao-core.clar`
- No cross-contract calls, single contract for the system.

### Commands
- Create new contract (already done in this repo): `clarinet contract new iotdao-core`
- Type-check: `clarinet check`
- Console: `clarinet console`

## Testing in Console (examples)
```clarity
;; as a member:
(contract-call? .iotdao-core propose-register {device-id: u1, owner: tx-sender, trust: u80, metadata: "camera-1"})
(contract-call? .iotdao-core vote {proposal-id: u1, support: true})
;; after period ends
(contract-call? .iotdao-core finalize u1)
```

## Security Notes
- All state changes are guarded by proposals and voting.
- Inputs validated with range checks; device ownership recorded.
- No reliance on external contracts or traits.
