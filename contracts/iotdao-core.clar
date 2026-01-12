;; IoTDAO Core Contract
;; DAO-Based IoT Security Framework
;; Single-contract design, no cross-contract calls or traits.


(define-constant ERR-NOT-MEMBER (err u100))
(define-constant ERR-ALREADY-INIT (err u101))
(define-constant ERR-NOT-FOUND (err u102))
(define-constant ERR-ALREADY-EXISTS (err u103))
(define-constant ERR-BAD-RANGE (err u104))
(define-constant ERR-ALREADY-VOTED (err u105))
(define-constant ERR-NOT-ACTIVE (err u106))
(define-constant ERR-TOO-EARLY (err u107))
(define-constant ERR-EXECUTED (err u108))
(define-constant ERR-NO-PERMISSION (err u109))

(define-constant ACTION-REGISTER u0)
(define-constant ACTION-SET-TRUST u1)
(define-constant ACTION-QUARANTINE u2)
(define-constant ACTION-UNQUARANTINE u3)
(define-constant ACTION-UPDATE-META u4)
(define-constant ACTION-ADD-MEMBER u5)
(define-constant ACTION-REMOVE-MEMBER u6)

(define-constant MIN-TRUST u0)
(define-constant MAX-TRUST u100)

(define-constant DEFAULT-VOTING-PERIOD u144)        ;; ~ 24 hours at ~10 min blocks (adjust as needed)
(define-constant DEFAULT-MIN-QUORUM u1)
(define-constant DEFAULT-APPROVAL-PCT u60)          ;; 60% for

;; ------------------------------------------------------------
;; State
;; ------------------------------------------------------------

(define-data-var initialized bool false)

(define-data-var voting-period uint DEFAULT-VOTING-PERIOD)
(define-data-var min-quorum uint DEFAULT-MIN-QUORUM)
(define-data-var approval-pct uint DEFAULT-APPROVAL-PCT)

(define-data-var proposal-counter uint u0)

(define-map members { who: principal } { active: bool })

(define-map devices
  { id: uint }
  {
    owner: principal,
    trust: uint,
    metadata: (string-ascii 128),
    quarantined: bool,
    registered: bool
  }
)

(define-map proposals
  { id: uint }
  {
    proposer: principal,
    start: uint,
    end: uint,
    action: uint,
    device-id: uint,
    new-trust: uint,
    flag: bool,
    metadata: (string-ascii 128),
    target: principal,
    executed: bool,
    canceled: bool
  }
)

(define-map votes
  { id: uint, voter: principal }
  { support: bool })

(define-map tallies
  { id: uint }
  { for: uint, against: uint })

;; ------------------------------------------------------------
;; Helpers
;; ------------------------------------------------------------

(define-read-only (is-initialized)
  (ok (var-get initialized))
)

(define-read-only (is-member (who principal))
  (default-to false (get active (map-get? members { who: who })))
)

(define-private (assert-member)
  (if (is-eq (is-member tx-sender) true)
      (ok true)
      ERR-NOT-MEMBER))

(define-read-only (get-governance)
  {
    voting-period: (var-get voting-period),
    min-quorum: (var-get min-quorum),
    approval-pct: (var-get approval-pct)
  }
)

(define-read-only (get-device (device-id uint))
  (match (map-get? devices { id: device-id })
    device (ok device)
    ERR-NOT-FOUND))

(define-read-only (get-proposal (id uint))
  (match (map-get? proposals { id: id })
    prop (ok prop)
    ERR-NOT-FOUND))

(define-read-only (get-tally (id uint))
  (ok (default-to { for: u0, against: u0 } (map-get? tallies { id: id })))
)

(define-private (bounded-trust (t uint))
  (if (and (>= t MIN-TRUST) (<= t MAX-TRUST))
      (ok t)
      ERR-BAD-RANGE))


(define-private (pct-at-least (num uint) (den uint) (pct uint))
  ;; true if num/den >= pct/100, avoid fractions: 100*num >= pct*den
  (>= (* u100 num) (* pct den))
)

(define-private (next-proposal-id)
  (let ((n (+ (var-get proposal-counter) u1)))
    (begin (var-set proposal-counter n) n))
)

(define-private (tally-increment (id uint) (support bool))
  (let ((t (default-to { for: u0, against: u0 } (map-get? tallies { id: id }))))
    (if support
        (map-set tallies { id: id } { for: (+ (get for t) u1), against: (get against t) })
        (map-set tallies { id: id } { for: (get for t), against: (+ (get against t) u1) }))
  )
)

;; ------------------------------------------------------------
;; Bootstrapping
;; ------------------------------------------------------------

(define-public (init-dao)
  (if (var-get initialized)
      ERR-ALREADY-INIT
      (begin
        (map-set members { who: tx-sender } { active: true })
        (var-set initialized true)
        (ok true)))
)

;; ------------------------------------------------------------
;; Proposal creation
;; ------------------------------------------------------------

(define-private (create-proposal (action uint) (device-id uint) (new-trust uint) (flag bool) (metadata (string-ascii 128)) (target principal))
  (begin
    (unwrap! (assert-member) ERR-NOT-MEMBER)
    (let ((sid (next-proposal-id)))
      (begin
        (map-set proposals { id: sid }
          {
            proposer: tx-sender,
            start: u0,
            end: u0,
            action: action,
            device-id: device-id,
            new-trust: new-trust,
            flag: flag,
            metadata: metadata,
            target: target,
            executed: false,
            canceled: false
          })
        (ok sid))))
)

(define-public (propose-register (p { device-id: uint, owner: principal, trust: uint, metadata: (string-ascii 128) }))
  (begin
    (unwrap! (assert-member) ERR-NOT-MEMBER)
    (unwrap! (bounded-trust (get trust p)) ERR-BAD-RANGE)
    (create-proposal ACTION-REGISTER (get device-id p) (get trust p) false (get metadata p) (get owner p))
  )
)

(define-public (propose-set-trust (p { device-id: uint, trust: uint }))
  (begin
    (unwrap! (assert-member) ERR-NOT-MEMBER)
    (unwrap! (bounded-trust (get trust p)) ERR-BAD-RANGE)
    (create-proposal ACTION-SET-TRUST (get device-id p) (get trust p) false "" tx-sender)
  )
)

(define-public (propose-quarantine (device-id uint))
  (create-proposal ACTION-QUARANTINE device-id u0 true "" tx-sender)
)

(define-public (propose-unquarantine (device-id uint))
  (create-proposal ACTION-UNQUARANTINE device-id u0 false "" tx-sender)
)

(define-public (propose-update-meta (p { device-id: uint, metadata: (string-ascii 128) }))
  (create-proposal ACTION-UPDATE-META (get device-id p) u0 false (get metadata p) tx-sender)
)

(define-public (propose-add-member (who principal))
  (create-proposal ACTION-ADD-MEMBER u0 u0 false "" who)
)

(define-public (propose-remove-member (who principal))
  (create-proposal ACTION-REMOVE-MEMBER u0 u0 false "" who)
)

;; ------------------------------------------------------------
;; Voting
;; ------------------------------------------------------------

(define-read-only (can-vote (id uint))
  (match (map-get? proposals { id: id })
    prop (ok (not (get executed prop)))
    ERR-NOT-FOUND))

(define-public (vote (p { proposal-id: uint, support: bool }))
  (begin
    (unwrap! (assert-member) ERR-NOT-MEMBER)
    (let ((id (get proposal-id p)))
      (match (map-get? proposals { id: id })
        prop
          (if (not (get executed prop))
              (match (map-get? votes { id: id, voter: tx-sender })
                existing ERR-ALREADY-VOTED
                (begin
                  (map-set votes { id: id, voter: tx-sender } { support: (get support p) })
                  (tally-increment id (get support p))
                  (ok true)))
              ERR-NOT-ACTIVE)
        ERR-NOT-FOUND)))
)

;; ------------------------------------------------------------
;; Finalization and Execution
;; ------------------------------------------------------------

(define-private (execute-register (prop { device-id: uint, new-trust: uint, metadata: (string-ascii 128), target: principal }))
  (let ((did (get device-id prop)))
    (match (map-get? devices { id: did })
      dev ERR-ALREADY-EXISTS
      (begin
        (map-set devices { id: did }
          { owner: (get target prop), trust: (get new-trust prop), metadata: (get metadata prop), quarantined: false, registered: true })
        (ok true))))
)

(define-private (execute-set-trust (prop { device-id: uint, new-trust: uint }))
  (let ((did (get device-id prop))
        (nt (get new-trust prop)))
    (begin
      (unwrap! (bounded-trust nt) ERR-BAD-RANGE)
      (match (map-get? devices { id: did })
        dev (begin
              (map-set devices { id: did }
                { owner: (get owner dev), trust: nt, metadata: (get metadata dev), quarantined: (get quarantined dev), registered: true })
              (ok true))
        ERR-NOT-FOUND)))
)

(define-private (execute-quarantine (prop { device-id: uint }))
  (let ((did (get device-id prop)))
    (match (map-get? devices { id: did })
      dev (begin
            (map-set devices { id: did }
              { owner: (get owner dev), trust: (get trust dev), metadata: (get metadata dev), quarantined: true, registered: true })
            (ok true))
      ERR-NOT-FOUND))
)

(define-private (execute-unquarantine (prop { device-id: uint }))
  (let ((did (get device-id prop)))
    (match (map-get? devices { id: did })
      dev (begin
            (map-set devices { id: did }
              { owner: (get owner dev), trust: (get trust dev), metadata: (get metadata dev), quarantined: false, registered: true })
            (ok true))
      ERR-NOT-FOUND))
)

(define-private (execute-update-meta (prop { device-id: uint, metadata: (string-ascii 128) }))
  (let ((did (get device-id prop)))
    (match (map-get? devices { id: did })
      dev (begin
            (map-set devices { id: did }
              { owner: (get owner dev), trust: (get trust dev), metadata: (get metadata prop), quarantined: (get quarantined dev), registered: true })
            (ok true))
      ERR-NOT-FOUND))
)

(define-private (execute-add-member (prop { target: principal }))
  (begin
    (map-set members { who: (get target prop) } { active: true })
    (ok true))
)

(define-private (execute-remove-member (prop { target: principal }))
  (begin
    (map-set members { who: (get target prop) } { active: false })
    (ok true))
)

(define-private (execute (id uint) (prop { action: uint, device-id: uint, new-trust: uint, flag: bool, metadata: (string-ascii 128), target: principal }))
  (if (is-eq (get action prop) ACTION-REGISTER)
      (execute-register { device-id: (get device-id prop), new-trust: (get new-trust prop), metadata: (get metadata prop), target: (get target prop) })
      (if (is-eq (get action prop) ACTION-SET-TRUST)
          (execute-set-trust { device-id: (get device-id prop), new-trust: (get new-trust prop) })
          (if (is-eq (get action prop) ACTION-QUARANTINE)
              (execute-quarantine { device-id: (get device-id prop) })
              (if (is-eq (get action prop) ACTION-UNQUARANTINE)
                  (execute-unquarantine { device-id: (get device-id prop) })
                  (if (is-eq (get action prop) ACTION-UPDATE-META)
                      (execute-update-meta { device-id: (get device-id prop), metadata: (get metadata prop) })
                      (if (is-eq (get action prop) ACTION-ADD-MEMBER)
                          (execute-add-member { target: (get target prop) })
                          (if (is-eq (get action prop) ACTION-REMOVE-MEMBER)
                              (execute-remove-member { target: (get target prop) })
                              (err u255))))))))
)

(define-read-only (proposal-result (id uint))
  (let ((t (default-to { for: u0, against: u0 } (map-get? tallies { id: id })))
        (q (var-get min-quorum))
        (pct (var-get approval-pct)))
    {
      for: (get for t),
      against: (get against t),
      total: (+ (get for t) (get against t)),
      quorum-met: (>= (+ (get for t) (get against t)) q),
      approved: (pct-at-least (get for t) (+ (get for t) (get against t)) pct)
    })
)

(define-public (finalize (id uint))
  (match (map-get? proposals { id: id })
    prop
      (if (get executed prop)
          ERR-EXECUTED
          (let ((res (proposal-result id)))
            (if (and (get quorum-met res) (get approved res))
                (begin
                  (map-set proposals { id: id }
                    {
                      proposer: (get proposer prop),
                      start: (get start prop),
                      end: (get end prop),
                      action: (get action prop),
                      device-id: (get device-id prop),
                      new-trust: (get new-trust prop),
                      flag: (get flag prop),
                      metadata: (get metadata prop),
                      target: (get target prop),
                      executed: true,
                      canceled: (get canceled prop)
                    })
                  (execute id { action: (get action prop), device-id: (get device-id prop), new-trust: (get new-trust prop), flag: (get flag prop), metadata: (get metadata prop), target: (get target prop) })
                )
                (ok false))))
    ERR-NOT-FOUND)
)

;; ------------------------------------------------------------
;; Direct reads and utilities
;; ------------------------------------------------------------

(define-read-only (device-trusted (device-id uint))
  (match (map-get? devices { id: device-id })
    dev (ok (and (not (get quarantined dev)) (> (get trust dev) u50)))
    ERR-NOT-FOUND))

(define-read-only (device-exists (device-id uint))
  (ok (is-some (map-get? devices { id: device-id })))
)

(define-read-only (member-count)
  ;; Approximation by iterating isn't supported; return unknown sentinel u0 in read-only context.
  (ok u0)
)

;; ------------------------------------------------------------
;; Admin governance parameter updates via proposals (optional extension)
;; For simplicity, not exposed as actions to keep scope focused.
;; ------------------------------------------------------------

;; End of iotdao-core.clar

;; title: iotdao-core
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

