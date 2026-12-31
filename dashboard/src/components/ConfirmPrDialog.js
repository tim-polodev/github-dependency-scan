import React, { useEffect, useRef, useState } from 'react';

function ConfirmPrDialog({ open, repoName, preflight, loading, submitting, error, onCancel, onConfirm }) {
  const dialogRef = useRef(null);
  const [acknowledged, setAcknowledged] = useState(false);

  const hasExistingPr = Boolean(preflight?.has_existing_pr);
  const existingPrs = preflight?.existing_prs || [];

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open) {
      setAcknowledged(false);
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
      dialog.returnValue = '';
    }
  }, [open]);

  const handleClose = () => {
    const dialog = dialogRef.current;
    if (dialog) {
      dialog.returnValue = '';
    }
    if (open) {
      onCancel();
    }
  };

  const handleConfirmClick = () => {
    if (hasExistingPr && !acknowledged) return;
    onConfirm(hasExistingPr && acknowledged);
  };

  return (
    <dialog
      ref={dialogRef}
      className="repo-modal"
      aria-labelledby="confirm-pr-title"
      onClose={handleClose}
    >
      <div className="repo-modal-body">
        <h1 id="confirm-pr-title" className="repo-modal-title">
          Create New Remediation PR
        </h1>
        <p className="repo-modal-subtitle">
          Repository: <strong>{repoName}</strong>
        </p>

        {loading && <p className="muted-text">Checking GitHub for open remediation pull requests…</p>}

        {error && (
          <div className="alert-box alert-error" role="alert">
            {error}
          </div>
        )}

        {!loading && preflight && (
          <>
            <div className="preflight-summary">
              <div>
                <span className="preflight-label">Default branch:</span>{' '}
                <code>{preflight.default_branch || 'main'}</code>
              </div>
              <div>
                <span className="preflight-label">Latest HIGH/CRITICAL findings:</span>{' '}
                <strong>{preflight.high_critical_count ?? 0}</strong>
              </div>
              <div>
                <span className="preflight-label">Remediation flow:</span>{' '}
                Full 2-Tier (Tier-1 deterministic audit fix → Tier-2 OpenCode AI Job if CVEs remain)
              </div>
            </div>

            {preflight.active_job && (
              <div className="alert-box alert-info">
                A manual job (<code>{preflight.active_job.job_name}</code>) is currently{' '}
                <strong>{preflight.active_job.status}</strong>.
              </div>
            )}

            {hasExistingPr ? (
              <div className="alert-box alert-warning">
                <strong>Duplicate PR Warning:</strong> {existingPrs.length} open auto-remediation pull request
                {existingPrs.length > 1 ? 's' : ''} already exist{existingPrs.length === 1 ? 's' : ''} for this
                repository.
                <ul className="existing-pr-list">
                  {existingPrs.map((pr) => (
                    <li key={pr.number}>
                      <a href={pr.html_url} target="_blank" rel="noopener noreferrer">
                        #{pr.number}: {pr.title}
                      </a>{' '}
                      <code className="branch-chip">{pr.head_ref}</code>
                    </li>
                  ))}
                </ul>
                <label className="confirm-checkbox">
                  <input
                    type="checkbox"
                    checked={acknowledged}
                    onChange={(e) => setAcknowledged(e.target.checked)}
                  />
                  <span>
                    I confirm I want to create a new PR even though an open remediation PR already exists.
                  </span>
                </label>
              </div>
            ) : (
              <div className="alert-box alert-success">
                No existing open auto-remediation pull requests were found. Proceeding will run the 2-Tier
                remediation flow and open a new PR if fixes succeed.
              </div>
            )}
          </>
        )}

        <div className="repo-modal-actions">
          <button
            type="button"
            className="btn btn-secondary"
            autoFocus
            onClick={() => onCancel()}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="button"
            className={hasExistingPr ? 'btn btn-danger' : 'btn btn-primary'}
            onClick={handleConfirmClick}
            disabled={loading || submitting || !preflight || (hasExistingPr && !acknowledged)}
          >
            {submitting
              ? 'Starting…'
              : hasExistingPr
              ? 'Create Duplicate PR Anyway'
              : 'Confirm & Create PR'}
          </button>
        </div>
      </div>
    </dialog>
  );
}

export default ConfirmPrDialog;
