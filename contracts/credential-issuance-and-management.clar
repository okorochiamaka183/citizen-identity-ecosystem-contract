
;; title: Credential Issuance and Management Smart Contract
;; version: 1.0.0
;; summary: Comprehensive digital credential issuance, verification, and management system
;; description: This contract manages digital credentials, certificates, licenses, and
;;              professional certifications with decentralized verification and privacy controls.

;; constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-UNAUTHORIZED (err u500))
(define-constant ERR-CREDENTIAL-NOT-FOUND (err u501))
(define-constant ERR-INVALID-ISSUER (err u502))
(define-constant ERR-INVALID-PARAMETERS (err u503))
(define-constant ERR-CREDENTIAL-REVOKED (err u504))
(define-constant ERR-CREDENTIAL-EXPIRED (err u505))
(define-constant ERR-INSUFFICIENT-PRIVILEGES (err u506))
(define-constant ERR-DUPLICATE-CREDENTIAL (err u507))
(define-constant ERR-ISSUER-NOT-AUTHORIZED (err u508))
(define-constant ERR-BATCH-LIMIT-EXCEEDED (err u509))

;; Credential types
(define-constant CRED-EDUCATION "education")
(define-constant CRED-PROFESSIONAL "professional")
(define-constant CRED-GOVERNMENT "government")
(define-constant CRED-HEALTH "health")
(define-constant CRED-EMPLOYMENT "employment")
(define-constant CRED-CERTIFICATION "certification")

;; Credential status
(define-constant STATUS-ACTIVE "active")
(define-constant STATUS-SUSPENDED "suspended")
(define-constant STATUS-REVOKED "revoked")
(define-constant STATUS-EXPIRED "expired")
(define-constant STATUS-PENDING "pending-verification")

;; Verification levels
(define-constant VERIFY-BASIC u1)
(define-constant VERIFY-STANDARD u2)
(define-constant VERIFY-ENHANCED u3)
(define-constant VERIFY-PREMIUM u4)

;; Privacy levels
(define-constant PRIVACY-PUBLIC u1)
(define-constant PRIVACY-RESTRICTED u2)
(define-constant PRIVACY-CONFIDENTIAL u3)
(define-constant PRIVACY-SECRET u4)

;; data vars
(define-data-var credential-counter uint u0)
(define-data-var issuer-counter uint u0)
(define-data-var verification-counter uint u0)
(define-data-var request-counter uint u0)
(define-data-var system-paused bool false)
(define-data-var max-batch-size uint u50)

;; data maps
(define-map digital-credentials
  uint
  {
    credential-id: uint,
    holder: principal,
    issuer: principal,
    credential-type: (string-ascii 30),
    credential-name: (string-ascii 100),
    description: (string-ascii 500),
    subject-details: (string-ascii 300),
    issuer-signature: (buff 64),
    credential-hash: (buff 32),
    issue-date: uint,
    expiry-date: (optional uint),
    verification-level: uint,
    privacy-level: uint,
    status: (string-ascii 20),
    metadata: (string-ascii 1000),
    tags: (list 10 (string-ascii 30)),
    revocation-reason: (optional (string-ascii 200)),
    verification-count: uint,
    last-verified: uint
  }
)

(define-map credential-issuers
  principal
  {
    issuer-id: uint,
    organization-name: (string-ascii 100),
    issuer-type: (string-ascii 30),
    authorized-credentials: (list 20 (string-ascii 30)),
    trust-score: uint,
    verification-level: uint,
    contact-info: (string-ascii 200),
    registration-date: uint,
    is-authorized: bool,
    total-issued: uint,
    total-revoked: uint,
    success-rate: uint,
    public-key: (buff 33),
    certification-authority: (optional principal)
  }
)

(define-map credential-verifications
  uint
  {
    credential-id: uint,
    verifier: principal,
    verification-method: (string-ascii 50),
    verification-result: bool,
    verification-score: uint,
    verification-date: uint,
    verification-notes: (string-ascii 300),
    blockchain-proof: (buff 32),
    external-references: (list 5 (string-ascii 100))
  }
)

(define-map credential-requests
  uint
  {
    request-id: uint,
    requester: principal,
    requested-issuer: principal,
    credential-type: (string-ascii 30),
    request-details: (string-ascii 500),
    supporting-documents: (list 10 (buff 32)),
    request-date: uint,
    processing-status: (string-ascii 20),
    approval-date: (optional uint),
    rejection-reason: (optional (string-ascii 200)),
    issued-credential-id: (optional uint)
  }
)

(define-map credential-templates
  {issuer: principal, template-id: uint}
  {
    template-name: (string-ascii 100),
    credential-type: (string-ascii 30),
    required-fields: (list 20 (string-ascii 50)),
    optional-fields: (list 10 (string-ascii 50)),
    validation-rules: (string-ascii 500),
    expiry-duration: (optional uint),
    verification-requirements: (list 5 (string-ascii 100)),
    template-version: uint,
    is-active: bool
  }
)

(define-map credential-sharing
  {credential-id: uint, shared-with: principal}
  {
    sharing-permissions: (list 10 (string-ascii 30)),
    shared-date: uint,
    expiry-date: (optional uint),
    access-count: uint,
    last-accessed: uint,
    sharing-purpose: (string-ascii 200)
  }
)

(define-map issuer-certifications
  {issuer: principal, certification-id: uint}
  {
    certification-type: (string-ascii 50),
    certifying-authority: principal,
    certification-date: uint,
    expiry-date: uint,
    certification-status: (string-ascii 20),
    certification-scope: (list 10 (string-ascii 50))
  }
)

(define-map credential-analytics
  uint
  {
    reporting-period: uint,
    total-credentials: uint,
    active-credentials: uint,
    revoked-credentials: uint,
    expired-credentials: uint,
    verification-requests: uint,
    successful-verifications: uint,
    average-verification-time: uint,
    top-issuers: (list 10 principal),
    top-credential-types: (list 10 (string-ascii 30))
  }
)

;; public functions

;; Register as a credential issuer
(define-public (register-issuer 
                (organization-name (string-ascii 100))
                (issuer-type (string-ascii 30))
                (authorized-credentials (list 20 (string-ascii 30)))
                (contact-info (string-ascii 200))
                (public-key (buff 33)))
  (let ((issuer-id (+ (var-get issuer-counter) u1)))
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? credential-issuers tx-sender)) ERR-DUPLICATE-CREDENTIAL)
    (asserts! (> (len organization-name) u0) ERR-INVALID-PARAMETERS)
    
    (map-set credential-issuers tx-sender {
      issuer-id: issuer-id,
      organization-name: organization-name,
      issuer-type: issuer-type,
      authorized-credentials: authorized-credentials,
      trust-score: u75,
      verification-level: VERIFY-BASIC,
      contact-info: contact-info,
      registration-date: block-height,
      is-authorized: true,
      total-issued: u0,
      total-revoked: u0,
      success-rate: u100,
      public-key: public-key,
      certification-authority: none
    })
    
    (var-set issuer-counter issuer-id)
    (ok issuer-id)
  )
)

;; Issue a new digital credential
(define-public (issue-credential 
                (holder principal)
                (credential-type (string-ascii 30))
                (credential-name (string-ascii 100))
                (description (string-ascii 500))
                (subject-details (string-ascii 300))
                (expiry-duration (optional uint))
                (verification-level uint)
                (privacy-level uint)
                (metadata (string-ascii 1000))
                (tags (list 10 (string-ascii 30))))
  (let (
    (credential-id (+ (var-get credential-counter) u1))
    (issuer-info (unwrap! (map-get? credential-issuers tx-sender) ERR-INVALID-ISSUER))
  )
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (get is-authorized issuer-info) ERR-ISSUER-NOT-AUTHORIZED)
    (asserts! (is-authorized-credential-type tx-sender credential-type) ERR-INSUFFICIENT-PRIVILEGES)
    (asserts! (<= verification-level VERIFY-PREMIUM) ERR-INVALID-PARAMETERS)
    (asserts! (<= privacy-level PRIVACY-SECRET) ERR-INVALID-PARAMETERS)
    
    (let (
      (credential-hash (hash160 (concat (unwrap-panic (to-consensus-buff? holder)) (unwrap-panic (to-consensus-buff? credential-name)))))
      (issuer-signature (hash160 (unwrap-panic (to-consensus-buff? credential-id))))
      (expiry-date (match expiry-duration
                     duration (some (+ block-height duration))
                     none))
    )
      ;; Create the credential
      (map-set digital-credentials credential-id {
        credential-id: credential-id,
        holder: holder,
        issuer: tx-sender,
        credential-type: credential-type,
        credential-name: credential-name,
        description: description,
        subject-details: subject-details,
        issuer-signature: (buff-to-buff-64 issuer-signature),
        credential-hash: credential-hash,
        issue-date: block-height,
        expiry-date: expiry-date,
        verification-level: verification-level,
        privacy-level: privacy-level,
        status: STATUS-ACTIVE,
        metadata: metadata,
        tags: tags,
        revocation-reason: none,
        verification-count: u0,
        last-verified: block-height
      })
      
      ;; Update issuer statistics
      (map-set credential-issuers tx-sender 
        (merge issuer-info {
          total-issued: (+ (get total-issued issuer-info) u1)
        }))
      
      (var-set credential-counter credential-id)
      (ok credential-id)
    )
  )
)

;; Verify a credential's authenticity
(define-public (verify-credential 
                (credential-id uint)
                (verification-method (string-ascii 50))
                (verification-notes (string-ascii 300)))
  (let (
    (verification-id (+ (var-get verification-counter) u1))
    (credential (unwrap! (map-get? digital-credentials credential-id) ERR-CREDENTIAL-NOT-FOUND))
  )
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (not (is-eq (get status credential) STATUS-REVOKED)) ERR-CREDENTIAL-REVOKED)
    
    ;; Check if credential is expired
    (asserts! (is-credential-valid credential-id) ERR-CREDENTIAL-EXPIRED)
    
    (let (
      (verification-score (calculate-verification-score (get issuer credential) (get verification-level credential) verification-method))
      (is-valid (>= verification-score u70))
      (blockchain-proof (hash160 (unwrap-panic (to-consensus-buff? {credential-id: credential-id, verifier: tx-sender, date: block-height}))))
    )
      ;; Record verification
      (map-set credential-verifications verification-id {
        credential-id: credential-id,
        verifier: tx-sender,
        verification-method: verification-method,
        verification-result: is-valid,
        verification-score: verification-score,
        verification-date: block-height,
        verification-notes: verification-notes,
        blockchain-proof: blockchain-proof,
        external-references: (list)
      })
      
      ;; Update credential verification count
      (map-set digital-credentials credential-id 
        (merge credential {
          verification-count: (+ (get verification-count credential) u1),
          last-verified: block-height
        }))
      
      (var-set verification-counter verification-id)
      (ok {verification-id: verification-id, valid: is-valid, score: verification-score})
    )
  )
)

;; Revoke a credential
(define-public (revoke-credential 
                (credential-id uint)
                (revocation-reason (string-ascii 200)))
  (let ((credential (unwrap! (map-get? digital-credentials credential-id) ERR-CREDENTIAL-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get issuer credential)) ERR-UNAUTHORIZED)
    (asserts! (not (is-eq (get status credential) STATUS-REVOKED)) ERR-CREDENTIAL-REVOKED)
    
    ;; Update credential status
    (map-set digital-credentials credential-id 
      (merge credential {
        status: STATUS-REVOKED,
        revocation-reason: (some revocation-reason)
      }))
    
    ;; Update issuer statistics
    (let ((issuer-info (unwrap! (map-get? credential-issuers tx-sender) ERR-INVALID-ISSUER)))
      (map-set credential-issuers tx-sender 
        (merge issuer-info {
          total-revoked: (+ (get total-revoked issuer-info) u1),
          success-rate: (calculate-issuer-success-rate tx-sender)
        }))
    )
    
    (ok true)
  )
)

;; Request a credential from an issuer
(define-public (request-credential 
                (issuer principal)
                (credential-type (string-ascii 30))
                (request-details (string-ascii 500))
                (supporting-documents (list 10 (buff 32))))
  (let ((request-id (+ (var-get request-counter) u1)))
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? credential-issuers issuer)) ERR-INVALID-ISSUER)
    (asserts! (is-authorized-credential-type issuer credential-type) ERR-INSUFFICIENT-PRIVILEGES)
    
    (map-set credential-requests request-id {
      request-id: request-id,
      requester: tx-sender,
      requested-issuer: issuer,
      credential-type: credential-type,
      request-details: request-details,
      supporting-documents: supporting-documents,
      request-date: block-height,
      processing-status: "submitted",
      approval-date: none,
      rejection-reason: none,
      issued-credential-id: none
    })
    
    (var-set request-counter request-id)
    (ok request-id)
  )
)

;; Batch verify multiple credentials
(define-public (batch-verify-credentials 
                (credential-ids (list 20 uint))
                (verification-method (string-ascii 50)))
  (let ((batch-size (len credential-ids)))
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (<= batch-size (var-get max-batch-size)) ERR-BATCH-LIMIT-EXCEEDED)
    
    (ok (map verify-single-credential credential-ids))
  )
)

;; Update credential status
(define-public (update-credential-status 
                (credential-id uint)
                (new-status (string-ascii 20)))
  (let ((credential (unwrap! (map-get? digital-credentials credential-id) ERR-CREDENTIAL-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get issuer credential)) ERR-UNAUTHORIZED)
    (asserts! (is-valid-status new-status) ERR-INVALID-PARAMETERS)
    
    (map-set digital-credentials credential-id 
      (merge credential {status: new-status}))
    
    (ok true)
  )
)

;; Share credential with specific party
(define-public (share-credential 
                (credential-id uint)
                (shared-with principal)
                (permissions (list 10 (string-ascii 30)))
                (expiry-duration (optional uint))
                (sharing-purpose (string-ascii 200)))
  (let ((credential (unwrap! (map-get? digital-credentials credential-id) ERR-CREDENTIAL-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get holder credential)) ERR-UNAUTHORIZED)
    
    (let ((expiry-date (match expiry-duration
                         duration (some (+ block-height duration))
                         none)))
      (map-set credential-sharing {credential-id: credential-id, shared-with: shared-with} {
        sharing-permissions: permissions,
        shared-date: block-height,
        expiry-date: expiry-date,
        access-count: u0,
        last-accessed: u0,
        sharing-purpose: sharing-purpose
      })
      
      (ok true)
    )
  )
)

;; read only functions

(define-read-only (get-credential (credential-id uint))
  (map-get? digital-credentials credential-id)
)

(define-read-only (get-issuer (issuer principal))
  (map-get? credential-issuers issuer)
)

(define-read-only (get-verification (verification-id uint))
  (map-get? credential-verifications verification-id)
)

(define-read-only (get-credential-request (request-id uint))
  (map-get? credential-requests request-id)
)

(define-read-only (get-credential-details (credential-id uint))
  (match (map-get? digital-credentials credential-id)
    credential (ok {
      basic-info: {
        name: (get credential-name credential),
        type: (get credential-type credential),
        issuer: (get issuer credential),
        status: (get status credential)
      },
      verification-info: {
        verification-level: (get verification-level credential),
        verification-count: (get verification-count credential),
        last-verified: (get last-verified credential)
      },
      validity-info: {
        issue-date: (get issue-date credential),
        expiry-date: (get expiry-date credential),
        is-valid: (is-credential-valid credential-id)
      }
    })
    ERR-CREDENTIAL-NOT-FOUND
  )
)

(define-read-only (get-issuer-credentials (issuer principal))
  (match (map-get? credential-issuers issuer)
    info (ok {
      organization: (get organization-name info),
      total-issued: (get total-issued info),
      total-revoked: (get total-revoked info),
      success-rate: (get success-rate info),
      trust-score: (get trust-score info)
    })
    ERR-INVALID-ISSUER
  )
)

(define-read-only (get-system-stats)
  {
    total-credentials: (var-get credential-counter),
    total-issuers: (var-get issuer-counter),
    total-verifications: (var-get verification-counter),
    total-requests: (var-get request-counter),
    system-status: (if (var-get system-paused) "paused" "active")
  }
)

;; private functions

(define-private (is-authorized-credential-type (issuer principal) (credential-type (string-ascii 30)))
  (match (map-get? credential-issuers issuer)
    info (is-some (index-of (get authorized-credentials info) credential-type))
    false
  )
)

(define-private (is-credential-valid (credential-id uint))
  (match (map-get? digital-credentials credential-id)
    credential (match (get expiry-date credential)
                 expiry (< block-height expiry)
                 true)
    false
  )
)

(define-private (calculate-verification-score (credential-issuer principal) (verification-level uint) (method (string-ascii 50)))
  ;; Simplified scoring based on issuer trust and verification level
  (let (
    (issuer-trust (match (map-get? credential-issuers credential-issuer)
                    info (get trust-score info)
                    u50))
    (verification-level-score (* verification-level u20))
    (method-score (if (is-eq method "blockchain")
                    u30
                    (if (is-eq method "digital-signature")
                      u25
                      u15)))
  )
    (if (<= (+ issuer-trust verification-level-score method-score) u100)
      (+ issuer-trust verification-level-score method-score)
      u100)
  )
)

(define-private (calculate-issuer-success-rate (issuer principal))
  (match (map-get? credential-issuers issuer)
    info (let ((total-issued (get total-issued info))
               (total-revoked (get total-revoked info)))
           (if (> total-issued u0)
             (/ (* (- total-issued total-revoked) u100) total-issued)
             u100))
    u0
  )
)

(define-private (verify-single-credential (credential-id uint))
  {credential-id: credential-id, valid: (is-credential-valid credential-id)}
)

(define-private (is-valid-status (status (string-ascii 20)))
  (or 
    (is-eq status STATUS-ACTIVE)
    (is-eq status STATUS-SUSPENDED)
    (is-eq status STATUS-REVOKED)
    (is-eq status STATUS-EXPIRED)
    (is-eq status STATUS-PENDING)
  )
)

(define-private (buff-to-buff-64 (input (buff 20)))
  ;; Convert buff 20 to buff 64 by padding with zeros
  (concat input 0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000)
)

