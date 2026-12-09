(() => {
  'use strict';

  const state = {
    user: null,
    csrfToken: null,
    authMode: 'login',
    activeTab: 'matches',
    issuedCodes: {}, // In-memory single-use codes revealed once to user in current session
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function announce(msg, isError = false) {
    const live = $('#live-announcement');
    const banner = $('#alert-banner');
    if (live) live.textContent = msg;
    if (banner) {
      banner.textContent = msg;
      banner.classList.remove('hidden', 'error');
      if (isError) banner.classList.add('error');
      window.clearTimeout(banner._timer);
      banner._timer = window.setTimeout(() => banner.classList.add('hidden'), 6500);
    }
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body && !(options.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
    }
    if (state.csrfToken && options.method && options.method !== 'GET') {
      headers['X-CSRF-Token'] = state.csrfToken;
    }
    const resp = await fetch(path, {
      credentials: 'same-origin',
      ...options,
      headers,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || `Request failed (${resp.status})`);
    }
    return data;
  }

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      if (!file) return resolve(null);
      if (file.size > 4 * 1024 * 1024) {
        return reject(new Error('Image exceeds the 4 MB upload limit.'));
      }
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(new Error('Could not read selected image.'));
      reader.readAsDataURL(file);
    });
  }

  function setDefaultDateTimes() {
    const now = new Date();
    now.setMinutes(now.getMinutes() - now.getTimezoneOffset());
    const localIso = now.toISOString().slice(0, 16);
    if ($('#lost-time') && !$('#lost-time').value) $('#lost-time').value = localIso;
    if ($('#found-time') && !$('#found-time').value) $('#found-time').value = localIso;
  }

  function openAuthModal(mode = 'login') {
    state.authMode = mode;
    updateAuthModalMode();
    $('#auth-modal').classList.remove('hidden');
    $('#auth-error').classList.add('hidden');
    $('#auth-email').focus();
  }

  function closeAuthModal() {
    $('#auth-modal').classList.add('hidden');
  }

  function updateAuthModalMode() {
    const isReg = state.authMode === 'register';
    $('#mode-login-btn').classList.toggle('active', !isReg);
    $('#mode-register-btn').classList.toggle('active', isReg);
    $('#auth-name-field').classList.toggle('hidden', !isReg);
    $('#auth-unit-field').classList.toggle('hidden', !isReg);
    $('#auth-modal-title').textContent = isReg ? 'Create TRACE Account' : 'Sign in to TRACE';
    $('#auth-submit-btn').textContent = isReg ? 'Create Account' : 'Sign in';
    $('#auth-name').required = isReg;
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    $$('.tabs-bar .tab-btn').forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    $$('.tab-panel').forEach((panel) => {
      panel.classList.toggle('hidden', panel.id !== `panel-${tabName}`);
    });
  }

  async function refreshHealth() {
    try {
      const h = await api('/api/health');
      const aiLabel = h.gemini_configured ? `Gemini (${h.gemini_model})` : 'Deterministic fallback (Gemini key unconfigured)';
      const dbLabel = h.storage_backend === 'firestore' ? 'Google Firestore' : 'Local in-memory store';
      $('#system-status-bar').textContent = `Active integrations: ${dbLabel} · AI Engine: ${aiLabel}`;
    } catch {
      $('#system-status-bar').textContent = 'System status unavailable.';
    }
  }

  function renderSessionUI() {
    const authed = Boolean(state.user);
    $('#auth-gate').classList.toggle('hidden', authed);
    $('#authenticated-workspace').classList.toggle('hidden', !authed);
    $('#nav-auth-btn').textContent = authed ? state.user.full_name.split(' ')[0] : 'Sign in';

    if (!authed) return;

    const u = state.user;
    $('#user-role-badge').textContent = `${u.role.toUpperCase()}${u.is_demo ? ' · DEMO SANDBOX' : ''}`;
    $('#user-greeting').textContent = u.full_name;
    $('#user-meta').textContent = `${u.email} · ${u.campus_unit}`;
    $('#demo-banner').classList.toggle('hidden', !u.is_demo);
    $('#tab-custodian-btn').classList.toggle('hidden', u.role !== 'custodian');

    $$('.demo-controls .btn-demo').forEach((btn) => {
      const persona = btn.dataset.persona;
      const isActive =
        (persona === 'loser' && u.email.includes('loser')) ||
        (persona === 'finder' && u.email.includes('finder')) ||
        (persona === 'custodian' && u.email.includes('custodian'));
      btn.classList.toggle('btn-secondary', isActive);
    });
  }

  async function loadWorkspaceData() {
    if (!state.user) return;
    try {
      const [dash, reportsData, matchesData, claimsData, notifsData, timelineData] = await Promise.all([
        api('/api/dashboard'),
        api('/api/reports'),
        api('/api/matches'),
        api('/api/claims'),
        api('/api/notifications'),
        api('/api/timeline'),
      ]);

      const m = dash.metrics;
      $('#m-lost').textContent = m.lost_reports;
      $('#m-found').textContent = m.found_reports;
      $('#m-matches').textContent = m.potential_matches;
      $('#m-pending').textContent = m.pending_claims;
      $('#m-awaiting').textContent = m.awaiting_collection;
      $('#m-recovered').textContent = m.recovered_items;
      $('#m-avg-time').textContent = m.avg_recovery_hours !== null ? `${m.avg_recovery_hours}h` : '—';

      renderReports(reportsData.reports || []);
      renderMatches(matchesData.matches || []);
      renderClaims(claimsData.claims || []);
      renderNotifications(notifsData.notifications || []);
      renderCustodianConsole(claimsData.claims || []);
      renderTimeline(timelineData.events || []);
    } catch (err) {
      announce(err.message, true);
    }
  }

  function renderReports(reports) {
    const container = $('#my-reports-list');
    if (!container) return;
    if (!reports.length) {
      container.innerHTML = '<div class="empty-state">No submitted reports yet. Use Report Lost or Report Found to submit an item.</div>';
      return;
    }
    container.innerHTML = reports
      .map((r) => `
        <article class="item-card">
          <div class="item-head">
            <div>
              <strong>[${esc(r.report_type.toUpperCase())}] ${esc(r.item_name)}</strong>
              <div class="muted">${esc(r.category)} · ${esc(r.location)} · ${esc(new Date(r.incident_at).toLocaleString())}</div>
            </div>
            <span class="status-chip">${esc(r.workflow_stage.replaceAll('_', ' '))}</span>
          </div>
          <p class="muted">${esc(r.description)}</p>
          ${r.private_evidence ? `<div class="protected-box"><strong>Protected Evidence (Private):</strong> ${esc(r.private_evidence)}</div>` : ''}
          ${r.has_image ? `<p class="muted" style="margin-top:0.5rem;"><a href="/api/reports/${esc(r.report_id)}/image" target="_blank" rel="noopener">View sanitized ${r.image_protected ? 'protected ' : ''}image</a></p>` : ''}
        </article>
      `)
      .join('');
  }

  function renderMatches(matches) {
    const container = $('#matches-list');
    if (!matches.length) {
      container.innerHTML = '<div class="empty-state">No candidate matches yet. Submit a lost or found report to trigger intelligent matching.</div>';
      return;
    }
    container.innerHTML = matches
      .map((m) => {
        const a = m.assessment || {};
        const isLostOwner = state.user && m.lost_owner_id === state.user.user_id;
        const scorePct = Math.round((m.rank_score || 0) * 100);
        const modeLabel = m.analysis_mode === 'deterministic_fallback' ? 'Deterministic Fallback' : m.analysis_mode;
        return `
          <article class="item-card">
            <div class="item-head">
              <div>
                <strong>${esc(m.found_item?.item_name || 'Found Item')}</strong>
                <div class="muted">${esc(m.found_item?.location || '')} · ${esc(modeLabel)}</div>
              </div>
              <span class="status-chip">${scorePct}% alignment</span>
            </div>
            <p class="muted">${esc(a.safe_explanation || '')}</p>
            <div class="factor-row">
              <div class="factor-box"><span>Visual</span><strong>${Math.round((a.visual_similarity || 0) * 100)}%</strong></div>
              <div class="factor-box"><span>Text</span><strong>${Math.round((a.description_similarity || 0) * 100)}%</strong></div>
              <div class="factor-box"><span>Location</span><strong>${Math.round((a.location_compatibility || 0) * 100)}%</strong></div>
              <div class="factor-box"><span>Time</span><strong>${Math.round((a.time_compatibility || 0) * 100)}%</strong></div>
            </div>
            <p class="muted"><em>${esc(m.score_disclaimer)}</em></p>
            ${
              isLostOwner && m.found_item?.status !== 'recovered'
                ? `<button type="button" class="btn btn-primary btn-sm js-initiate-claim" data-match-id="${esc(m.match_id)}">Verify Ownership &amp; Claim</button>`
                : ''
            }
          </article>
        `;
      })
      .join('');
  }

  function renderClaims(claims) {
    const container = $('#claims-list');
    const mine = claims.filter((c) => c.claimant_user_id === state.user?.user_id);
    if (!mine.length) {
      container.innerHTML = '<div class="empty-state">No active ownership claims. Initiate a claim from a candidate match when ready.</div>';
      return;
    }
    container.innerHTML = mine
      .map((c) => {
        const canAnswer = c.status === 'pending_answers' || c.status === 'rejected';
        const isApproved = c.status === 'approved_for_collection';
        const revealedCode = state.issuedCodes[c.claim_id];

        let actionHtml = '';
        if (canAnswer) {
          const qs = (c.questions || [])
            .map(
              (q, idx) => `
              <div class="field">
                <label for="ans-${esc(c.claim_id)}-${idx}">Q${idx + 1}: ${esc(q)}</label>
                <input id="ans-${esc(c.claim_id)}-${idx}" class="js-claim-ans" data-claim-id="${esc(c.claim_id)}" type="text" required placeholder="Enter specific identifying detail" />
              </div>`
            )
            .join('');
          actionHtml = `
            <form class="form-grid js-answer-form" data-claim-id="${esc(c.claim_id)}">
              ${qs}
              <div class="field full">
                <button type="submit" class="btn btn-primary btn-sm">Submit Verification Answers (${c.attempts_used}/${c.max_attempts} used)</button>
              </div>
            </form>
          `;
        } else if (isApproved) {
          actionHtml = `
            <div class="code-banner">
              <div><strong>Approved for Collection</strong> · Location: ${esc(c.collection_location || 'Campus Security Desk')}</div>
              ${
                revealedCode
                  ? `<div style="margin-top:0.45rem;">Single-Use Collection Code: <span class="code-value">${esc(revealedCode)}</span></div>`
                  : `<div style="margin-top:0.5rem;"><button type="button" class="btn btn-gold btn-sm js-issue-code" data-claim-id="${esc(c.claim_id)}">Generate Single-Use Collection Code</button></div>`
              }
            </div>
          `;
        }

        const evalBox = c.evaluation
          ? `<p class="muted"><strong>Evaluation:</strong> ${esc(c.evaluation.safe_summary)}</p>`
          : '';

        return `
          <article class="item-card">
            <div class="item-head">
              <div>
                <strong>${esc(c.found_item?.item_name || c.claim_id)}</strong>
                <div class="muted">Claim ${esc(c.claim_id)} · Attempts ${c.attempts_used}/${c.max_attempts}</div>
              </div>
              <span class="status-chip ${c.status === 'locked' || c.status === 'rejected' ? 'danger' : ''}">${esc(c.status.replaceAll('_', ' '))}</span>
            </div>
            ${evalBox}
            ${c.custodian_note ? `<p class="muted"><strong>Custodian Note:</strong> ${esc(c.custodian_note)}</p>` : ''}
            ${actionHtml}
          </article>
        `;
      })
      .join('');
  }

  function renderCustodianConsole(claims) {
    const container = $('#custodian-claims-list');
    if (state.user?.role !== 'custodian') {
      container.innerHTML = '<div class="empty-state">Authorized custodian privileges required.</div>';
      return;
    }
    if (!claims.length) {
      container.innerHTML = '<div class="empty-state">No claims queued for custodian review yet.</div>';
      return;
    }
    container.innerHTML = claims
      .map((c) => {
        const evidence = c.found_item?.private_evidence || 'Not provided';
        const qa = (c.questions || [])
          .map((q, i) => `<li><strong>${esc(q)}</strong><br/>Answer: ${esc((c.answers || [])[i] || 'Pending')}</li>`)
          .join('');
        const canDecide = ['under_custodian_review', 'conflict_review', 'pending_answers', 'locked'].includes(c.status);
        const canHandover = c.status === 'approved_for_collection';

        return `
          <article class="item-card">
            <div class="item-head">
              <div>
                <strong>${esc(c.found_item?.item_name || c.claim_id)} — Claimant: ${esc(c.claimant_name)}</strong>
                <div class="muted">Claim ${esc(c.claim_id)} · Evaluation: ${esc(c.evaluation?.recommendation || 'pending')}</div>
              </div>
              <span class="status-chip ${c.status === 'conflict_review' ? 'warn' : ''}">${esc(c.status.replaceAll('_', ' '))}</span>
            </div>
            <div class="protected-box" style="margin-bottom:0.7rem;">
              <strong>Protected Evidence (Custodian Only):</strong> ${esc(evidence)}
            </div>
            <ul style="margin:0 0 0.7rem;padding-left:1.1rem;font-size:0.86rem;">${qa}</ul>
            ${
              canDecide
                ? `<div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
                     <button type="button" class="btn btn-primary btn-sm js-custodian-decide" data-claim-id="${esc(c.claim_id)}" data-decision="approve">Approve &amp; Authorize Collection</button>
                     <button type="button" class="btn btn-danger btn-sm js-custodian-decide" data-claim-id="${esc(c.claim_id)}" data-decision="reject">Decline Claim</button>
                   </div>`
                : ''
            }
            ${
              canHandover
                ? `<form class="form-grid js-handover-form" data-claim-id="${esc(c.claim_id)}" style="margin-top:0.8rem;">
                     <div class="field">
                       <label for="code-${esc(c.claim_id)}">Claimant Single-Use Collection Code</label>
                       <input id="code-${esc(c.claim_id)}" type="text" required placeholder="e.g., 7K9M-2P4X" />
                     </div>
                     <div class="field" style="align-self:end;">
                       <button type="submit" class="btn btn-secondary btn-sm">Confirm Physical Handover</button>
                     </div>
                   </form>`
                : ''
            }
          </article>
        `;
      })
      .join('');
  }

  function renderNotifications(notifications) {
    const unread = notifications.filter((n) => !n.read).length;
    $('#notif-badge').textContent = unread;
    const container = $('#notifications-list');
    if (!notifications.length) {
      container.innerHTML = '<div class="empty-state">No notifications yet.</div>';
      return;
    }
    container.innerHTML = notifications
      .map(
        (n) => `
        <article class="item-card">
          <div class="item-head">
            <div>
              <strong>${esc(n.title)}</strong>
              <div class="muted">${esc(new Date(n.created_at).toLocaleString())}</div>
            </div>
            ${
              n.read
                ? '<span class="status-chip">Read</span>'
                : `<button type="button" class="btn btn-outline btn-sm js-read-notif" data-id="${esc(n.notification_id)}">Mark read</button>`
            }
          </div>
          <p class="muted" style="margin:0;">${esc(n.message)}</p>
        </article>`
      )
      .join('');
  }

  function renderTimeline(events) {
    const container = $('#timeline-list');
    if (!events.length) {
      container.innerHTML = '<div class="empty-state">Agent events will appear here as reports and verifications execute.</div>';
      return;
    }
    container.innerHTML = events
      .map(
        (e) => `
        <article class="item-card">
          <div class="item-head">
            <div>
              <strong>${esc(e.agent_name)} — ${esc(e.action)}</strong>
              <div class="muted">${esc(new Date(e.created_at).toLocaleString())}</div>
            </div>
            <span class="status-chip">${esc(e.workflow_stage.replaceAll('_', ' '))}</span>
          </div>
          <p class="muted" style="margin:0;">${esc(e.safe_summary)}</p>
        </article>`
      )
      .join('');
  }

  async function enterDemoPersona(persona = 'loser') {
    try {
      const res = await api('/api/demo/session', {
        method: 'POST',
        body: JSON.stringify({ persona }),
      });
      state.user = res.user;
      state.csrfToken = res.csrf_token;
      closeAuthModal();
      renderSessionUI();
      await loadWorkspaceData();
      announce(`Demo sandbox active as ${state.user.full_name}.`);
      $('#workspace').scrollIntoView({ behavior: 'smooth' });
    } catch (err) {
      announce(err.message, true);
    }
  }

  async function bootstrap() {
    setDefaultDateTimes();
    await refreshHealth();

    try {
      const me = await api('/api/auth/me');
      if (me.authenticated) {
        state.user = me.user;
        state.csrfToken = me.csrf_token;
        renderSessionUI();
        await loadWorkspaceData();
      }
    } catch {
      // Unauthenticated initial state
    }

    // Hero & header action triggers
    $$('[data-action="demo"], #nav-demo-btn, #launch-demo-btn, #modal-demo-btn').forEach((btn) =>
      btn.addEventListener('click', () => enterDemoPersona('loser'))
    );
    $$('[data-action="report-lost"]').forEach((btn) =>
      btn.addEventListener('click', () => {
        if (!state.user) return openAuthModal('login');
        switchTab('report-lost');
        $('#workspace').scrollIntoView({ behavior: 'smooth' });
      })
    );
    $$('[data-action="report-found"]').forEach((btn) =>
      btn.addEventListener('click', () => {
        if (!state.user) return openAuthModal('login');
        switchTab('report-found');
        $('#workspace').scrollIntoView({ behavior: 'smooth' });
      })
    );
    $$('[data-action="track"]').forEach((btn) =>
      btn.addEventListener('click', () => {
        if (!state.user) return openAuthModal('login');
        switchTab('matches');
        $('#workspace').scrollIntoView({ behavior: 'smooth' });
      })
    );

    $('#nav-auth-btn').addEventListener('click', () => {
      if (state.user) $('#workspace').scrollIntoView({ behavior: 'smooth' });
      else openAuthModal('login');
    });
    $('#open-auth-modal-btn').addEventListener('click', () => openAuthModal('login'));
    $('#close-auth-modal').addEventListener('click', closeAuthModal);
    $('#mode-login-btn').addEventListener('click', () => {
      state.authMode = 'login';
      updateAuthModalMode();
    });
    $('#mode-register-btn').addEventListener('click', () => {
      state.authMode = 'register';
      updateAuthModalMode();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !$('#auth-modal').classList.contains('hidden')) {
        closeAuthModal();
      }
    });

    // Auth form submit
    $('#auth-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const submitBtn = $('#auth-submit-btn');
      const errBox = $('#auth-error');
      errBox.classList.add('hidden');
      submitBtn.disabled = true;
      try {
        const endpoint = state.authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
        const body =
          state.authMode === 'register'
            ? {
                full_name: $('#auth-name').value.trim(),
                email: $('#auth-email').value.trim(),
                password: $('#auth-password').value,
                campus_unit: $('#auth-unit').value.trim() || 'Main Campus',
              }
            : {
                email: $('#auth-email').value.trim(),
                password: $('#auth-password').value,
              };
        const res = await api(endpoint, { method: 'POST', body: JSON.stringify(body) });
        state.user = res.user;
        state.csrfToken = res.csrf_token;
        closeAuthModal();
        renderSessionUI();
        await loadWorkspaceData();
        announce(`Signed in as ${state.user.full_name}.`);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      } finally {
        submitBtn.disabled = false;
      }
    });

    $('#sign-out-btn').addEventListener('click', async () => {
      await api('/api/auth/logout', { method: 'POST' });
      state.user = null;
      state.csrfToken = null;
      state.issuedCodes = {};
      renderSessionUI();
      announce('Signed out cleanly.');
    });

    $('#refresh-all-btn').addEventListener('click', loadWorkspaceData);
    $('#reset-demo-btn').addEventListener('click', async () => {
      try {
        await api('/api/demo/reset', { method: 'POST' });
        state.issuedCodes = {};
        await loadWorkspaceData();
        announce('Demo sandbox reset to initial campus scenario.');
      } catch (err) {
        announce(err.message, true);
      }
    });

    $$('.demo-controls .btn-demo').forEach((btn) =>
      btn.addEventListener('click', () => enterDemoPersona(btn.dataset.persona))
    );

    $$('.tabs-bar .tab-btn').forEach((btn) =>
      btn.addEventListener('click', () => switchTab(btn.dataset.tab))
    );

    // Lost & Found report submissions
    async function handleReportSubmit(formEl, reportType, btnEl) {
      btnEl.disabled = true;
      try {
        const fd = new FormData(formEl);
        const file = formEl.querySelector('input[type="file"]')?.files?.[0];
        const image_base64 = await fileToBase64(file);
        const payload = {
          report_type: reportType,
          item_name: String(fd.get('item_name') || '').trim(),
          category: String(fd.get('category') || 'other'),
          location: String(fd.get('location') || '').trim(),
          incident_at: new Date(String(fd.get('incident_at'))).toISOString(),
          description: String(fd.get('description') || '').trim(),
          private_evidence: String(fd.get('private_evidence') || '').trim(),
          suggested_handover_point: String(fd.get('suggested_handover_point') || 'Central Campus Security Desk').trim(),
          image_base64,
        };
        const res = await api('/api/reports', { method: 'POST', body: JSON.stringify(payload) });
        formEl.reset();
        setDefaultDateTimes();
        await loadWorkspaceData();
        switchTab('matches');
        announce(`Report submitted. ${res.matches_found} candidate match(es) identified.`);
      } catch (err) {
        announce(err.message, true);
      } finally {
        btnEl.disabled = false;
      }
    }

    $('#lost-form').addEventListener('submit', (e) => {
      e.preventDefault();
      handleReportSubmit(e.target, 'lost', $('#lost-submit-btn'));
    });

    $('#found-form').addEventListener('submit', (e) => {
      e.preventDefault();
      handleReportSubmit(e.target, 'found', $('#found-submit-btn'));
    });

    // Delegated dynamic actions inside workspace
    $('#workspace').addEventListener('click', async (e) => {
      const claimBtn = e.target.closest('.js-initiate-claim');
      if (claimBtn) {
        claimBtn.disabled = true;
        try {
          await api('/api/claims', {
            method: 'POST',
            body: JSON.stringify({ match_id: claimBtn.dataset.matchId }),
          });
          await loadWorkspaceData();
          announce('Ownership verification questions generated.');
        } catch (err) {
          announce(err.message, true);
          claimBtn.disabled = false;
        }
        return;
      }

      const codeBtn = e.target.closest('.js-issue-code');
      if (codeBtn) {
        codeBtn.disabled = true;
        try {
          const res = await api(`/api/claims/${codeBtn.dataset.claimId}/issue-code`, { method: 'POST' });
          state.issuedCodes[codeBtn.dataset.claimId] = res.collection_code;
          await loadWorkspaceData();
          announce('Single-use collection code generated. Present it to the campus custodian.');
        } catch (err) {
          announce(err.message, true);
          codeBtn.disabled = false;
        }
        return;
      }

      const decideBtn = e.target.closest('.js-custodian-decide');
      if (decideBtn) {
        decideBtn.disabled = true;
        try {
          const res = await api(`/api/claims/${decideBtn.dataset.claimId}/decision`, {
            method: 'POST',
            body: JSON.stringify({
              decision: decideBtn.dataset.decision,
              note: decideBtn.dataset.decision === 'approve' ? 'Ownership details verified by custodian.' : 'Insufficient proof of ownership.',
              collection_location: 'Central Campus Security Desk, Block A',
            }),
          });
          if (res.collection_code) {
            state.issuedCodes[decideBtn.dataset.claimId] = res.collection_code;
          }
          await loadWorkspaceData();
          announce(`Claim ${decideBtn.dataset.decision}d.`);
        } catch (err) {
          announce(err.message, true);
          decideBtn.disabled = false;
        }
        return;
      }

      const readBtn = e.target.closest('.js-read-notif');
      if (readBtn) {
        await api(`/api/notifications/${readBtn.dataset.id}/read`, { method: 'POST' });
        await loadWorkspaceData();
      }
    });

    $('#workspace').addEventListener('submit', async (e) => {
      const ansForm = e.target.closest('.js-answer-form');
      if (ansForm) {
        e.preventDefault();
        const claimId = ansForm.dataset.claimId;
        const answers = Array.from(ansForm.querySelectorAll('.js-claim-ans')).map((i) => i.value.trim());
        const btn = ansForm.querySelector('button[type="submit"]');
        btn.disabled = true;
        try {
          const res = await api(`/api/claims/${claimId}/verify`, {
            method: 'POST',
            body: JSON.stringify({ answers }),
          });
          await loadWorkspaceData();
          announce(`Verification evaluated: ${res.claim.status.replaceAll('_', ' ')}.`);
        } catch (err) {
          announce(err.message, true);
          btn.disabled = false;
        }
        return;
      }

      const handoverForm = e.target.closest('.js-handover-form');
      if (handoverForm) {
        e.preventDefault();
        const claimId = handoverForm.dataset.claimId;
        const code = handoverForm.querySelector('input').value.trim();
        const btn = handoverForm.querySelector('button[type="submit"]');
        btn.disabled = true;
        try {
          await api(`/api/claims/${claimId}/handover`, {
            method: 'POST',
            body: JSON.stringify({ collection_code: code, custodian_note: 'Verified physical handover at desk.' }),
          });
          delete state.issuedCodes[claimId];
          await loadWorkspaceData();
          announce('Physical handover confirmed! Item marked as recovered.');
        } catch (err) {
          announce(err.message, true);
          btn.disabled = false;
        }
      }
    });
  }

  document.addEventListener('DOMContentLoaded', bootstrap);
})();
