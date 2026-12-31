import React, { useEffect, useRef, useState } from 'react';
import api from '../api/client';

const AGENTS_MD_TEMPLATE = `# Repository AI Remediation Guidelines

## Build & Test Commands
- Install dependencies: \`npm ci\` (or \`pip install -r requirements.txt\`)
- Run tests: \`npm test -- --watchAll=false\` (or \`pytest -q\`)
- Build: \`npm run build\`

## Remediation Rules
- Prefer minimal, targeted dependency version bumps and lockfile updates.
- Do not disable, delete, or skip existing tests.
- Do not modify CI workflows (\`.github/workflows/\`), secrets, or \`.env\` files.
- If a major version bump requires code changes, keep the refactor minimal and summarize it clearly.
`;

function AgentsMdEditor({ owner, repo, showNotification, onSaved }) {
  const [content, setContent] = useState('');
  const [updatedAt, setUpdatedAt] = useState('');
  const [githubSha, setGithubSha] = useState(null);
  const [loading, setLoading] = useState(false);
  const [loadingGithub, setLoadingGithub] = useState(false);
  const [saving, setSaving] = useState(false);
  const [pushing, setPushing] = useState(false);
  const [pushOpen, setPushOpen] = useState(false);
  const [createPr, setCreatePr] = useState(true);
  const [commitMessage, setCommitMessage] = useState('chore: add/update centralized AGENTS.md');
  const [branch, setBranch] = useState('');
  const [lastPushResult, setLastPushResult] = useState(null);

  const pushDialogRef = useRef(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setLastPushResult(null);
    api
      .getAgentsMd(owner, repo, false)
      .then((res) => {
        if (!active) return;
        setContent(res.data?.content || '');
        setUpdatedAt(res.data?.updated_at || '');
        setGithubSha(res.data?.github_sha || null);
      })
      .catch((err) => {
        if (!active) return;
        showNotification?.(err.response?.data?.detail || 'Failed to load AGENTS.md', 'error');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [owner, repo, showNotification]);

  useEffect(() => {
    const dialog = pushDialogRef.current;
    if (!dialog) return;
    if (pushOpen && !dialog.open) {
      dialog.showModal();
    } else if (!pushOpen && dialog.open) {
      dialog.close();
      dialog.returnValue = '';
    }
  }, [pushOpen]);

  const handleLoadFromGithub = async () => {
    setLoadingGithub(true);
    try {
      const res = await api.getAgentsMd(owner, repo, true);
      const gh = res.data?.github;
      if (gh?.exists) {
        setContent(gh.content || '');
        setGithubSha(gh.sha || null);
        showNotification?.('Loaded AGENTS.md from GitHub into editor. Save to store centrally.', 'success');
      } else {
        showNotification?.('No AGENTS.md file exists in the GitHub repository yet.', 'info');
      }
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to fetch AGENTS.md from GitHub', 'error');
    } finally {
      setLoadingGithub(false);
    }
  };

  const handleSaveCentral = async () => {
    setSaving(true);
    try {
      const res = await api.saveAgentsMd(owner, repo, content);
      setUpdatedAt(res.data?.updated_at || '');
      showNotification?.('Centralized AGENTS.md saved to MongoDB.', 'success');
      onSaved?.();
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to save AGENTS.md', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handlePushToGithub = async () => {
    if (!content.trim()) {
      showNotification?.('AGENTS.md content cannot be empty.', 'error');
      return;
    }
    setPushing(true);
    try {
      const res = await api.pushAgentsMd(owner, repo, {
        content,
        branch: branch.trim() || null,
        commit_message: commitMessage.trim() || 'chore: add/update centralized AGENTS.md',
        create_pr: createPr,
      });
      setGithubSha(res.data?.sha || null);
      setUpdatedAt(res.data?.updated_at || '');
      setLastPushResult(res.data);
      setPushOpen(false);
      onSaved?.();
      showNotification?.(
        res.data?.pr_url
          ? 'Opened PR to add/update AGENTS.md on GitHub.'
          : 'Committed AGENTS.md directly to GitHub.',
        'success'
      );
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to push AGENTS.md to GitHub', 'error');
    } finally {
      setPushing(false);
    }
  };

  return (
    <div className="agents-md-editor">
      <div className="section-toolbar">
        <div>
          <h3>Centralized AGENTS.md</h3>
          <p className="muted-text">
            Stored in MongoDB and injected temporarily into the AI remediation worker during OpenCode runs (never
            polluting remediation PR diffs). You can also push it to GitHub below.
          </p>
        </div>
        <div className="toolbar-actions">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setContent(AGENTS_MD_TEMPLATE)}
            disabled={loading || saving}
          >
            Insert Template
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={handleLoadFromGithub}
            disabled={loading || loadingGithub}
          >
            {loadingGithub ? 'Loading…' : 'Load from GitHub'}
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={handleSaveCentral}
            disabled={loading || saving}
          >
            {saving ? 'Saving…' : 'Save Centralized'}
          </button>
          <button
            type="button"
            className="btn btn-success btn-sm"
            onClick={() => setPushOpen(true)}
            disabled={loading || !content.trim()}
          >
            Push to GitHub
          </button>
        </div>
      </div>

      <div className="agents-meta">
        <span>
          Last saved: <strong>{updatedAt ? new Date(updatedAt).toLocaleString() : 'Never'}</strong>
        </span>
        {githubSha && (
          <span>
            Last pushed SHA: <code>{githubSha.slice(0, 10)}</code>
          </span>
        )}
      </div>

      {lastPushResult && (
        <div className="alert-box alert-success">
          {lastPushResult.pr_url ? (
            <>
              PR created:{' '}
              <a href={lastPushResult.pr_url} target="_blank" rel="noopener noreferrer">
                {lastPushResult.pr_url}
              </a>
            </>
          ) : (
            <>
              Committed to <code>{lastPushResult.branch}</code>
              {lastPushResult.commit_url && (
                <>
                  {' '}
                  (
                  <a href={lastPushResult.commit_url} target="_blank" rel="noopener noreferrer">
                    view commit
                  </a>
                  )
                </>
              )}
            </>
          )}
        </div>
      )}

      {loading ? (
        <p className="muted-text">Loading AGENTS.md…</p>
      ) : (
        <textarea
          className="code-editor"
          aria-label="AGENTS.md content"
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder="# Add repository-specific build, test, and AI remediation guidelines here..."
          rows={16}
        />
      )}

      <dialog
        ref={pushDialogRef}
        className="repo-modal"
        aria-labelledby="push-agents-title"
        onClose={() => {
          if (pushDialogRef.current) pushDialogRef.current.returnValue = '';
          setPushOpen(false);
        }}
      >
        <div className="repo-modal-body">
          <h1 id="push-agents-title" className="repo-modal-title">
            Push AGENTS.md to GitHub
          </h1>
          <p className="repo-modal-subtitle">
            Repository: <strong>{owner}/{repo}</strong>
          </p>

          <div className="form-grid-single">
            <label className="form-field">
              <span>Mode</span>
              <div className="radio-group">
                <label className="radio-option">
                  <input
                    type="radio"
                    name="pushMode"
                    checked={createPr}
                    onChange={() => setCreatePr(true)}
                  />
                  <span>Open a Pull Request (safer)</span>
                </label>
                <label className="radio-option">
                  <input
                    type="radio"
                    name="pushMode"
                    checked={!createPr}
                    onChange={() => setCreatePr(false)}
                  />
                  <span>Commit directly to branch</span>
                </label>
              </div>
            </label>

            <label className="form-field">
              <span>Target / Base branch (optional)</span>
              <input
                type="text"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="Defaults to repo default branch"
              />
            </label>

            <label className="form-field">
              <span>Commit / PR message</span>
              <input
                type="text"
                value={commitMessage}
                onChange={(e) => setCommitMessage(e.target.value)}
              />
            </label>
          </div>

          <div className="repo-modal-actions">
            <button
              type="button"
              className="btn btn-secondary"
              autoFocus
              onClick={() => setPushOpen(false)}
              disabled={pushing}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handlePushToGithub}
              disabled={pushing}
            >
              {pushing ? 'Pushing…' : createPr ? 'Open PR with AGENTS.md' : 'Commit AGENTS.md'}
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}

export default AgentsMdEditor;
