(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u401))
(define-constant ERR-INVALID-STATE (err u400))
(define-constant ERR-NOT-FOUND (err u404))

(define-map risk-assessments
  { facility-id: principal, assessment-id: uint }
  {
    timestamp: uint,
    risk-level: (string-ascii 20),
    violent-incident-count: uint,
    staff-injury-incidents: uint,
    security-gaps: uint,
    threat-assessment: (string-ascii 500)
  }
)

(define-map de-escalation-training
  { staff-id: principal, facility-id: principal }
  {
    completion-date: uint,
    certification-level: (string-ascii 50),
    last-refresher-date: uint,
    is-active: bool,
    training-hours: uint
  }
)

(define-map security-protocols
  { protocol-id: uint, facility-id: principal }
  {
    protocol-name: (string-ascii 100),
    implementation-date: uint,
    last-updated: uint,
    protocol-type: (string-ascii 50),
    status: (string-ascii 20)
  }
)

(define-map incident-response
  { incident-id: uint }
  {
    facility-id: principal,
    report-date: uint,
    incident-type: (string-ascii 100),
    severity-level: (string-ascii 20),
    responders-count: uint,
    resolution-date: (optional uint),
    status: (string-ascii 20)
  }
)

(define-map facility-safety-profile
  { facility-id: principal }
  {
    total-staff: uint,
    trained-staff: uint,
    security-protocols-count: uint,
    incidents-ytd: uint,
    safety-score: uint,
    last-audit-date: uint
  }
)

(define-data-var next-assessment-id uint u1)
(define-data-var next-protocol-id uint u1)
(define-data-var next-incident-id uint u1)

(define-public (submit-risk-assessment (facility-id principal) (risk-level (string-ascii 20)) (violent-count uint) (injury-count uint) (gaps uint) (threat-details (string-ascii 500)))
  (let ((assessment-id (var-get next-assessment-id)))
    (begin
      (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
      (map-set risk-assessments
        { facility-id: facility-id, assessment-id: assessment-id }
        {
          timestamp: u0,
          risk-level: risk-level,
          violent-incident-count: violent-count,
          staff-injury-incidents: injury-count,
          security-gaps: gaps,
          threat-assessment: threat-details
        }
      )
      (var-set next-assessment-id (+ assessment-id u1))
      (ok assessment-id)
    )
  )
)

(define-public (record-training-completion (staff-id principal) (facility-id principal) (cert-level (string-ascii 50)) (hours uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set de-escalation-training
      { staff-id: staff-id, facility-id: facility-id }
      {
        completion-date: u0,
        certification-level: cert-level,
        last-refresher-date: u0,
        is-active: true,
        training-hours: hours
      }
    )
    (ok true)
  )
)

(define-public (add-security-protocol (facility-id principal) (protocol-name (string-ascii 100)) (protocol-type (string-ascii 50)))
  (let ((protocol-id (var-get next-protocol-id)))
    (begin
      (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
      (map-set security-protocols
        { protocol-id: protocol-id, facility-id: facility-id }
        {
          protocol-name: protocol-name,
          implementation-date: u0,
          last-updated: u0,
          protocol-type: protocol-type,
          status: "active"
        }
      )
      (var-set next-protocol-id (+ protocol-id u1))
      (ok protocol-id)
    )
  )
)

(define-public (report-incident (facility-id principal) (incident-type (string-ascii 100)) (severity (string-ascii 20)) (responders uint))
  (let ((incident-id (var-get next-incident-id)))
    (begin
      (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
      (map-set incident-response
        { incident-id: incident-id }
        {
          facility-id: facility-id,
          report-date: u0,
          incident-type: incident-type,
          severity-level: severity,
          responders-count: responders,
          resolution-date: none,
          status: "reported"
        }
      )
      (var-set next-incident-id (+ incident-id u1))
      (ok incident-id)
    )
  )
)

(define-public (update-incident-resolution (incident-id uint))
  (if (is-eq tx-sender CONTRACT-OWNER)
    (let ((incident (map-get? incident-response { incident-id: incident-id })))
      (if (is-some incident)
        (let ((inc (unwrap-panic incident)))
          (begin
            (map-set incident-response
              { incident-id: incident-id }
              (merge inc {
                resolution-date: (some u0),
                status: "resolved"
              })
            )
            (ok true)
          )
        )
        (err ERR-NOT-FOUND)
      )
    )
    (err ERR-NOT-AUTHORIZED)
  )
)

(define-public (update-facility-profile (facility-id principal) (total-staff uint) (trained-staff uint) (protocols uint) (incidents uint) (score uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set facility-safety-profile
      { facility-id: facility-id }
      {
        total-staff: total-staff,
        trained-staff: trained-staff,
        security-protocols-count: protocols,
        incidents-ytd: incidents,
        safety-score: score,
        last-audit-date: u0
      }
    )
    (ok true)
  )
)

(define-read-only (get-risk-assessment (facility-id principal) (assessment-id uint))
  (map-get? risk-assessments { facility-id: facility-id, assessment-id: assessment-id })
)

(define-read-only (get-training-status (staff-id principal) (facility-id principal))
  (map-get? de-escalation-training { staff-id: staff-id, facility-id: facility-id })
)

(define-read-only (get-facility-profile (facility-id principal))
  (map-get? facility-safety-profile { facility-id: facility-id })
)

(define-read-only (get-incident (incident-id uint))
  (map-get? incident-response { incident-id: incident-id })
)

