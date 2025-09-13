
;; title: Digital Identity Registry and Verification Smart Contract
;; version: 1.0.0
;; summary: Comprehensive blockchain-based citizen identity management and verification system
;; description: This contract manages digital citizen identities with advanced verification,
;;              fraud detection, document management, and comprehensive audit trails.

;; constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-UNAUTHORIZED (err u400))
(define-constant ERR-CITIZEN-NOT-FOUND (err u401))
(define-constant ERR-ALREADY-REGISTERED (err u402))
(define-constant ERR-INVALID-PARAMETERS (err u403))
(define-constant ERR-DOCUMENT-NOT-FOUND (err u404))
(define-constant ERR-INVALID-VERIFICATION (err u405))
(define-constant ERR-FRAUD-DETECTED (err u406))
(define-constant ERR-IDENTITY-LOCKED (err u407))
(define-constant ERR-INSUFFICIENT-VERIFICATION (err u408))

;; Identity status constants
(define-constant STATUS-PENDING "pending")
(define-constant STATUS-VERIFIED "verified")
(define-constant STATUS-SUSPENDED "suspended")
(define-constant STATUS-LOCKED "locked")
(define-constant STATUS-FRAUD-ALERT "fraud-alert")

;; Document types
(define-constant DOC-PASSPORT "passport")
(define-constant DOC-DRIVERS-LICENSE "drivers-license")
(define-constant DOC-NATIONAL-ID "national-id")
(define-constant DOC-BIRTH-CERTIFICATE "birth-certificate")
(define-constant DOC-UTILITY-BILL "utility-bill")
(define-constant DOC-BANK-STATEMENT "bank-statement")

;; Verification levels
(define-constant LEVEL-BASIC u1)
(define-constant LEVEL-INTERMEDIATE u2)
(define-constant LEVEL-ADVANCED u3)
(define-constant LEVEL-PREMIUM u4)

;; data vars
(define-data-var citizen-counter uint u0)
(define-data-var document-counter uint u0)
(define-data-var verification-counter uint u0)
(define-data-var fraud-report-counter uint u0)
(define-data-var system-paused bool false)
(define-data-var minimum-verification-level uint u2)

;; data maps
(define-map citizen-identities
  principal
  {
    citizen-id: uint,
    full-name: (string-ascii 100),
    email: (string-ascii 100),
    phone: (string-ascii 20),
    date-of-birth: (string-ascii 10),
    nationality: (string-ascii 50),
    address: (string-ascii 200),
    biometric-hash: (buff 32),
    identity-status: (string-ascii 20),
    verification-level: uint,
    registration-date: uint,
    last-updated: uint,
    last-activity: uint,
    verified-documents: (list 10 (string-ascii 30)),
    trust-score: uint,
    fraud-alerts: uint,
    is-active: bool
  }
)

(define-map identity-documents
  uint
  {
    citizen: principal,
    document-type: (string-ascii 30),
    document-hash: (buff 32),
    issuing-authority: (string-ascii 100),
    document-number: (string-ascii 50),
    issue-date: (string-ascii 10),
    expiry-date: (string-ascii 10),
    verification-status: (string-ascii 20),
    verification-date: uint,
    verifier: (optional principal),
    metadata: (string-ascii 500)
  }
)

(define-map identity-verifications
  uint
  {
    citizen: principal,
    verification-type: (string-ascii 30),
    verification-method: (string-ascii 50),
    verification-data: (string-ascii 200),
    verification-result: bool,
    verification-score: uint,
    verifier: principal,
    verification-date: uint,
    validity-period: uint,
    verification-notes: (string-ascii 200)
  }
)

(define-map fraud-reports
  uint
  {
    reported-citizen: principal,
    reporter: principal,
    report-type: (string-ascii 30),
    description: (string-ascii 500),
    evidence-hash: (optional (buff 32)),
    severity-level: uint,
    investigation-status: (string-ascii 20),
    report-date: uint,
    resolution-date: (optional uint),
    resolution-notes: (optional (string-ascii 300))
  }
)

(define-map biometric-templates
  principal
  {
    fingerprint-hash: (optional (buff 32)),
    facial-recognition-hash: (optional (buff 32)),
    voice-print-hash: (optional (buff 32)),
    iris-scan-hash: (optional (buff 32)),
    template-version: uint,
    last-updated: uint,
    quality-score: uint
  }
)

(define-map identity-history
  {citizen: principal, entry-id: uint}
  {
    action-type: (string-ascii 30),
    action-description: (string-ascii 200),
    performed-by: principal,
    timestamp: uint,
    old-values: (optional (string-ascii 300)),
    new-values: (optional (string-ascii 300)),
    verification-level-change: (optional uint)
  }
)

(define-map verification-authorities
  principal
  {
    authority-name: (string-ascii 100),
    authority-type: (string-ascii 30),
    verification-permissions: (list 10 (string-ascii 30)),
    trust-level: uint,
    is-authorized: bool,
    registration-date: uint,
    total-verifications: uint,
    success-rate: uint
  }
)

;; public functions

;; Register a new citizen identity
(define-public (register-citizen 
                (full-name (string-ascii 100))
                (email (string-ascii 100))
                (phone (string-ascii 20))
                (date-of-birth (string-ascii 10))
                (nationality (string-ascii 50))
                (address (string-ascii 200))
                (biometric-hash (buff 32)))
  (let ((citizen-id (+ (var-get citizen-counter) u1)))
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? citizen-identities tx-sender)) ERR-ALREADY-REGISTERED)
    (asserts! (> (len full-name) u0) ERR-INVALID-PARAMETERS)
    (asserts! (> (len email) u0) ERR-INVALID-PARAMETERS)
    (asserts! (is-valid-email email) ERR-INVALID-PARAMETERS)
    
    ;; Create citizen identity
    (map-set citizen-identities tx-sender {
      citizen-id: citizen-id,
      full-name: full-name,
      email: email,
      phone: phone,
      date-of-birth: date-of-birth,
      nationality: nationality,
      address: address,
      biometric-hash: biometric-hash,
      identity-status: STATUS-PENDING,
      verification-level: LEVEL-BASIC,
      registration-date: block-height,
      last-updated: block-height,
      last-activity: block-height,
      verified-documents: (list),
      trust-score: u50,
      fraud-alerts: u0,
      is-active: true
    })
    
    ;; Record biometric template
    (map-set biometric-templates tx-sender {
      fingerprint-hash: (some biometric-hash),
      facial-recognition-hash: none,
      voice-print-hash: none,
      iris-scan-hash: none,
      template-version: u1,
      last-updated: block-height,
      quality-score: u75
    })
    
    ;; Record registration in history
    (map-set identity-history {citizen: tx-sender, entry-id: u1} {
      action-type: "registration",
      action-description: "Initial citizen identity registration",
      performed-by: tx-sender,
      timestamp: block-height,
      old-values: none,
      new-values: (some "Initial registration"),
      verification-level-change: (some LEVEL-BASIC)
    })
    
    (var-set citizen-counter citizen-id)
    (ok citizen-id)
  )
)

;; Comprehensive identity verification
(define-public (verify-identity 
                (citizen principal)
                (verification-type (string-ascii 30))
                (verification-method (string-ascii 50))
                (verification-data (string-ascii 200)))
  (let (
    (verification-id (+ (var-get verification-counter) u1))
    (citizen-info (unwrap! (map-get? citizen-identities citizen) ERR-CITIZEN-NOT-FOUND))
  )
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (get is-active citizen-info) ERR-IDENTITY-LOCKED)
    (asserts! (not (is-eq (get identity-status citizen-info) STATUS-LOCKED)) ERR-IDENTITY-LOCKED)
    
    (let (
      (verification-score (calculate-verification-score verification-type verification-method))
      (is-successful (>= verification-score u70))
      (new-verification-level (if is-successful 
                                (if (<= (+ (get verification-level citizen-info) u1) LEVEL-PREMIUM)
                                  (+ (get verification-level citizen-info) u1)
                                  LEVEL-PREMIUM)
                                (get verification-level citizen-info)))
    )
      ;; Record verification attempt
      (map-set identity-verifications verification-id {
        citizen: citizen,
        verification-type: verification-type,
        verification-method: verification-method,
        verification-data: verification-data,
        verification-result: is-successful,
        verification-score: verification-score,
        verifier: tx-sender,
        verification-date: block-height,
        validity-period: u52560, ;; ~1 year in blocks
        verification-notes: (if is-successful "Verification successful" "Verification failed")
      })
      
      ;; Update citizen info if successful
      (if is-successful
        (let (
          (new-trust-score (if (<= (+ (get trust-score citizen-info) u10) u100)
                             (+ (get trust-score citizen-info) u10)
                             u100))
          (new-status (if (>= new-verification-level (var-get minimum-verification-level)) 
                         STATUS-VERIFIED 
                         STATUS-PENDING))
        )
          (map-set citizen-identities citizen 
            (merge citizen-info {
              verification-level: new-verification-level,
              identity-status: new-status,
              trust-score: new-trust-score,
              last-updated: block-height,
              last-activity: block-height
            }))
          
          ;; Record in history
          (let ((history-id (+ (get-identity-history-count citizen) u1)))
            (map-set identity-history {citizen: citizen, entry-id: history-id} {
              action-type: "verification",
              action-description: "Identity verification completed",
              performed-by: tx-sender,
              timestamp: block-height,
              old-values: none,
              new-values: (some verification-type),
              verification-level-change: (some new-verification-level)
            })
          )
        )
        ;; Handle failed verification
        (let ((new-fraud-alerts (+ (get fraud-alerts citizen-info) u1)))
          (if (> new-fraud-alerts u3)
            (map-set citizen-identities citizen 
              (merge citizen-info {
                identity-status: STATUS-FRAUD-ALERT,
                fraud-alerts: new-fraud-alerts,
                last-updated: block-height
              }))
            (map-set citizen-identities citizen 
              (merge citizen-info {
                fraud-alerts: new-fraud-alerts,
                last-updated: block-height
              }))
          )
        )
      )
      
      (var-set verification-counter verification-id)
      (ok {verification-id: verification-id, success: is-successful, score: verification-score})
    )
  )
)

;; Add and verify documents
(define-public (add-document 
                (document-type (string-ascii 30))
                (document-hash (buff 32))
                (issuing-authority (string-ascii 100))
                (document-number (string-ascii 50))
                (issue-date (string-ascii 10))
                (expiry-date (string-ascii 10))
                (metadata (string-ascii 500)))
  (let ((document-id (+ (var-get document-counter) u1)))
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? citizen-identities tx-sender)) ERR-CITIZEN-NOT-FOUND)
    (asserts! (is-valid-document-type document-type) ERR-INVALID-PARAMETERS)
    
    (map-set identity-documents document-id {
      citizen: tx-sender,
      document-type: document-type,
      document-hash: document-hash,
      issuing-authority: issuing-authority,
      document-number: document-number,
      issue-date: issue-date,
      expiry-date: expiry-date,
      verification-status: STATUS-PENDING,
      verification-date: u0,
      verifier: none,
      metadata: metadata
    })
    
    ;; Update citizen's document list
    (let ((citizen-info (unwrap! (map-get? citizen-identities tx-sender) ERR-CITIZEN-NOT-FOUND)))
      (let ((updated-docs (unwrap! (as-max-len? (append (get verified-documents citizen-info) document-type) u10) ERR-INVALID-PARAMETERS)))
        (map-set citizen-identities tx-sender 
          (merge citizen-info {
            verified-documents: updated-docs,
            last-updated: block-height
          }))
      )
    )
    
    (var-set document-counter document-id)
    (ok document-id)
  )
)

;; Verify document authenticity
(define-public (verify-document (document-id uint) (is-authentic bool))
  (let ((document (unwrap! (map-get? identity-documents document-id) ERR-DOCUMENT-NOT-FOUND)))
    (asserts! (is-verification-authority tx-sender) ERR-UNAUTHORIZED)
    
    (map-set identity-documents document-id 
      (merge document {
        verification-status: (if is-authentic STATUS-VERIFIED STATUS-SUSPENDED),
        verification-date: block-height,
        verifier: (some tx-sender)
      }))
    
    ;; Update citizen trust score based on document verification
    (let ((citizen-info (unwrap! (map-get? citizen-identities (get citizen document)) ERR-CITIZEN-NOT-FOUND)))
      (let ((score-change (if is-authentic u5 (- u10))))
        (map-set citizen-identities (get citizen document)
          (merge citizen-info {
            trust-score: (if is-authentic 
                           (if (<= (+ (get trust-score citizen-info) score-change) u100)
                             (+ (get trust-score citizen-info) score-change)
                             u100)
                           (if (>= (get trust-score citizen-info) u10)
                             (- (get trust-score citizen-info) u10)
                             u0)),
            last-updated: block-height
          }))
      )
    )
    (ok is-authentic)
  )
)

;; Report identity fraud
(define-public (report-fraud 
                (reported-citizen principal)
                (report-type (string-ascii 30))
                (description (string-ascii 500))
                (evidence-hash (optional (buff 32)))
                (severity-level uint))
  (let ((report-id (+ (var-get fraud-report-counter) u1)))
    (asserts! (not (var-get system-paused)) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? citizen-identities reported-citizen)) ERR-CITIZEN-NOT-FOUND)
    (asserts! (<= severity-level u5) ERR-INVALID-PARAMETERS)
    
    (map-set fraud-reports report-id {
      reported-citizen: reported-citizen,
      reporter: tx-sender,
      report-type: report-type,
      description: description,
      evidence-hash: evidence-hash,
      severity-level: severity-level,
      investigation-status: "pending",
      report-date: block-height,
      resolution-date: none,
      resolution-notes: none
    })
    
    ;; Automatically suspend if high severity
    (if (>= severity-level u4)
      (let ((citizen-info (unwrap! (map-get? citizen-identities reported-citizen) ERR-CITIZEN-NOT-FOUND)))
        (map-set citizen-identities reported-citizen 
          (merge citizen-info {
            identity-status: STATUS-FRAUD-ALERT,
            fraud-alerts: (+ (get fraud-alerts citizen-info) u1),
            is-active: false
          }))
      )
      true
    )
    
    (var-set fraud-report-counter report-id)
    (ok report-id)
  )
)

;; Update citizen profile
(define-public (update-profile 
                (field-name (string-ascii 20))
                (new-value (string-ascii 200)))
  (let ((citizen-info (unwrap! (map-get? citizen-identities tx-sender) ERR-CITIZEN-NOT-FOUND)))
    (asserts! (get is-active citizen-info) ERR-IDENTITY-LOCKED)
    (asserts! (>= (get verification-level citizen-info) LEVEL-INTERMEDIATE) ERR-INSUFFICIENT-VERIFICATION)
    
    ;; Update based on field type
    (let (
      (updated-info 
        (if (is-eq field-name "address")
          (merge citizen-info {address: new-value, last-updated: block-height})
          citizen-info)
      )
    )
      (map-set citizen-identities tx-sender updated-info)
      
      ;; Record change in history
      (let ((history-id (+ (get-identity-history-count tx-sender) u1)))
        (map-set identity-history {citizen: tx-sender, entry-id: history-id} {
          action-type: "profile-update",
          action-description: "Profile field updated",
          performed-by: tx-sender,
          timestamp: block-height,
          old-values: none,
          new-values: (some new-value),
          verification-level-change: none
        })
      )
      (ok true)
    )
  )
)

;; read only functions

(define-read-only (get-citizen-identity (citizen principal))
  (map-get? citizen-identities citizen)
)

(define-read-only (get-document (document-id uint))
  (map-get? identity-documents document-id)
)

(define-read-only (get-verification (verification-id uint))
  (map-get? identity-verifications verification-id)
)

(define-read-only (get-fraud-report (report-id uint))
  (map-get? fraud-reports report-id)
)

(define-read-only (get-identity-status (citizen principal))
  (match (map-get? citizen-identities citizen)
    info (ok {
      status: (get identity-status info),
      verification-level: (get verification-level info),
      trust-score: (get trust-score info),
      is-active: (get is-active info)
    })
    ERR-CITIZEN-NOT-FOUND
  )
)

(define-read-only (get-verification-history (citizen principal))
  (ok {
    total-verifications: (get-citizen-verifications-count citizen),
    last-verification: (get-last-verification-date citizen),
    verification-level: (get-citizen-verification-level citizen)
  })
)

(define-read-only (get-system-stats)
  {
    total-citizens: (var-get citizen-counter),
    total-documents: (var-get document-counter),
    total-verifications: (var-get verification-counter),
    total-fraud-reports: (var-get fraud-report-counter),
    system-paused: (var-get system-paused)
  }
)

;; private functions

(define-private (is-valid-email (email (string-ascii 100)))
  (and 
    (> (len email) u5)
    (is-some (index-of email "@"))
  )
)

(define-private (is-valid-document-type (doc-type (string-ascii 30)))
  (or 
    (is-eq doc-type DOC-PASSPORT)
    (is-eq doc-type DOC-DRIVERS-LICENSE)
    (is-eq doc-type DOC-NATIONAL-ID)
    (is-eq doc-type DOC-BIRTH-CERTIFICATE)
    (is-eq doc-type DOC-UTILITY-BILL)
    (is-eq doc-type DOC-BANK-STATEMENT)
  )
)

(define-private (calculate-verification-score 
                 (verification-type (string-ascii 30))
                 (verification-method (string-ascii 50)))
  ;; Simplified scoring algorithm
  (if (is-eq verification-type "biometric")
    u90
    (if (is-eq verification-type "document")
      u80
      (if (is-eq verification-type "knowledge")
        u60
        u40
      )
    )
  )
)

(define-private (is-verification-authority (authority principal))
  (match (map-get? verification-authorities authority)
    auth-info (get is-authorized auth-info)
    false
  )
)

(define-private (get-identity-history-count (citizen principal))
  ;; Simplified count - in production would use counter
  u1
)

(define-private (get-citizen-verifications-count (citizen principal))
  ;; Simplified count
  u1
)

(define-private (get-last-verification-date (citizen principal))
  block-height
)

(define-private (get-citizen-verification-level (citizen principal))
  (match (map-get? citizen-identities citizen)
    info (get verification-level info)
    u0
  )
)

