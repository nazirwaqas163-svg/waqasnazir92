/* Shared dashboard request rules and guided workflows. */
function dashboardRequest(path, options, orgKey, adminKey, principal) {
  const url = new URL(path, 'https://dashboard.invalid');
  const route = url.pathname;
  const method = (options.method || 'GET').toUpperCase();
  const headers = Object.assign({'Content-Type': 'application/json'}, options.headers || {});
  const adminRoute = /^\/(admin|agents|circuit-breaker|compliance|drift|synthesis|trust|agt|ledger|alerts|topology|swarm|shadow|legal-hold|replay|session|pulse|events|webhooks)(\/|$)/.test(route)
    || route === '/org/policies';
  if (orgKey && route !== '/health' && !adminRoute) headers['X-API-Key'] = orgKey;
  if (adminRoute && adminKey) {
    if (principal && principal.org_id) {
      const scoped = (method === 'GET' && ['/admin/whoami','/admin/authorization-ledger',
        '/admin/authorization-ledger/integrity','/org/policies','/webhooks','/webhooks/deliveries','/agents/isolated'].includes(route))
        || (method === 'POST' && (['/org/policies','/webhooks','/admin/agent-tokens'].includes(route)
          || /^\/agents\/[^/]+\/(isolate|release)$/.test(route)
          || /^\/admin\/registry\/[^/]+\/[^/]+\/review$/.test(route)))
        || (method === 'DELETE' && /^\/(org\/policies|webhooks)\/[^/]+$/.test(route));
      if (!scoped) throw Object.assign(new Error('This page requires workspace-wide administrator access. Ask your administrator for help.'),{status:403});
      if (method === 'GET' && route !== '/admin/whoami') url.searchParams.set('org_id', principal.org_id);
    }
    headers['X-Admin-API-Key'] = adminKey;
  }
  return {path: url.pathname + url.search, headers};
}

function dashboardError(status) {
  if (status === 401) return 'Connect a valid workspace or administrator key in Settings.';
  if (status === 403) return 'Your access does not permit this action. Contact your workspace administrator.';
  if (status >= 500) return 'The service is temporarily unavailable. Please try again.';
  return 'The request could not be completed. Please try again.';
}

function describeHealthReason(reason) {
  if (String(reason).includes('upstream LLM')) return 'The AI model connection is not configured. Basic monitoring remains available.';
  return String(reason);
}

let motherBefore = null;
let guidedCases = [];
function workspaceCard(title, description) {
  const card=document.createElement('article'), heading=document.createElement('h3'), detail=document.createElement('p');
  card.className='settings-card';
  heading.textContent=title;
  detail.textContent=description;
  card.append(heading,detail);
  return card;
}
async function loadWorkspaceTopology() {
  const list=document.getElementById('workspace-topology'), message=document.getElementById('workspace-topology-message');
  list.replaceChildren();
  if (!ORG_API_KEY) { message.textContent='Connect your workspace in Settings to see its topology.'; return; }
  message.textContent='Loading agent connections…';
  try {
    const response=await apiFetch('/v1/topology',{cache:'no-store'});
    if (!response.ok) throw new Error(dashboardError(response.status));
    const graph=await response.json(), nodes=graph.nodes||[], edges=graph.edges||[];
    const agents=nodes.filter(n=>n.type==='agent'), sessions=new Map(nodes.filter(n=>n.type==='session').map(n=>[n.id,n]));
    const isolated=new Set(graph.isolated_agent_ids||[]);
    message.textContent=agents.length+' agents · '+sessions.size+' sessions · '+edges.length+' connections. Based on up to 500 recent events.';
    if (!agents.length) { message.textContent='No registered or observed agents yet. Register an agent or send its events to see connections.'; return; }
    agents.forEach(agent=>{
      const card=workspaceCard(agent.label||agent.agent_id, (agent.registered?'Registered':'Unregistered')+' · '+agent.events+' events'+(isolated.has(agent.agent_id)?' · Isolated':''));
      const links=edges.filter(e=>e.source===agent.id&&e.type==='owns');
      if (links.length) {
        const details=document.createElement('details'), summary=document.createElement('summary');
        summary.textContent='Sessions ('+links.length+')';
        details.append(summary);
        links.forEach(edge=>{
          const session=sessions.get(edge.target);
          if (!session) return;
          const row=document.createElement('p');
          row.textContent='↳ '+session.session_id+' · '+session.turns+' events'+(session.parent_session_id?' · Started by '+session.parent_session_id:'');
          details.append(row);
        });
        card.append(details);
      } else {
        const empty=document.createElement('small'); empty.textContent='No sessions in recent events.'; card.append(empty);
      }
      list.append(card);
    });
    const spawned=edges.filter(e=>e.type==='spawned');
    if (spawned.length) {
      const card=workspaceCard('Session connections','Sessions started by other sessions.');
      spawned.forEach(e=>{const row=document.createElement('p');row.textContent=e.source.replace(/^session:/,'')+' → '+e.target.replace(/^session:/,'');card.append(row);});
      list.append(card);
    }
  } catch(error) { list.replaceChildren(); message.textContent=error.message||'Topology is unavailable. Please retry.'; }
}
async function loadWorkspacePolicies() {
  const list=document.getElementById('workspace-policies'), message=document.getElementById('workspace-policies-message');
  list.replaceChildren();
  if (!ORG_API_KEY) { message.textContent='Connect your workspace in Settings to see its policies.'; return; }
  message.textContent='Loading active policies…';
  try {
    const response=await apiFetch('/v1/org/policies',{cache:'no-store'});
    if (!response.ok) throw new Error(dashboardError(response.status));
    const data=await response.json(), policies=data.policies||[];
    message.textContent=policies.length?policies.length+' active policies.':'No active policies have been created for this workspace.';
    policies.forEach(policy=>{
      const card=workspaceCard(policy.name||policy.policy_id,policy.description||'Policy ID '+policy.policy_id);
      const rules=Array.isArray(policy.rules)?policy.rules:(policy.rules&&Array.isArray(policy.rules.rules)?policy.rules.rules:null);
      if (rules) rules.forEach(rule=>{
        const row=document.createElement('p');
        row.textContent=String(rule.action||'Rule')+' when output contains '+String(rule.match||rule.keyword||'a configured condition');
        card.append(row);
      });
      if (!rules && policy.rules) {
        const detail=document.createElement('pre'); detail.textContent=JSON.stringify(policy.rules,null,2); card.append(detail);
      }
      list.append(card);
    });
  } catch(error) { list.replaceChildren(); message.textContent=error.message||'Policies are unavailable. Please retry.'; }
}
function addGuidedCase() {
  const value = id => document.getElementById(id).value.trim();
  const id = value('case-name'), actual = value('case-actual'), expected = value('case-expected');
  const evaluator = value('case-rule');
  if (!id || !actual || !expected) { showWorkbenchMessage('evaluation-message','Enter a test name, sample answer and expected text.',true); return; }
  if (guidedCases.some(c => c.case_id === id)) { showWorkbenchMessage('evaluation-message','Use a unique test name.',true); return; }
  guidedCases.push({case_id:id, candidate_output:actual, evaluator, expected});
  ['case-name','case-actual','case-expected'].forEach(id => document.getElementById(id).value='');
  renderGuidedCases();
  showWorkbenchMessage('evaluation-message','Test added. Add another or save the test set.');
}
function renderGuidedCases() {
  const list=document.getElementById('guided-case-list');
  list.replaceChildren();
  guidedCases.forEach((item,index) => {
    const row=document.createElement('div'), label=document.createElement('span'), remove=document.createElement('button');
    row.className='home-event'; label.textContent=item.case_id+' · '+item.evaluator;
    remove.type='button'; remove.textContent='Remove'; remove.onclick=()=>{guidedCases.splice(index,1);renderGuidedCases();};
    row.append(label,remove); list.append(row);
  });
}
async function loadMotherBrain(append=false) {
  const list=document.getElementById('mother-decisions'), message=document.getElementById('mother-message');
  const org=(ORG_ID && ORG_ID!=='demo-org' ? ORG_ID : null) || (ADMIN_PRINCIPAL && ADMIN_PRINCIPAL.org_id);
  if (!ADMIN_API_KEY || !org || org==='demo-org') {
    message.textContent='Connect your workspace and an administrator key in Settings to review decisions.';
    list.replaceChildren(); document.getElementById('mother-more').hidden=true; return;
  }
  if (ADMIN_PRINCIPAL && ADMIN_PRINCIPAL.org_id && ADMIN_PRINCIPAL.org_id!==org) {
    message.textContent='The workspace and administrator keys belong to different workspaces.';
    list.replaceChildren(); document.getElementById('mother-more').hidden=true; return;
  }
  message.textContent='Loading decisions…';
  try {
    const query=new URLSearchParams({org_id:org,limit:'50'});
    if (append && motherBefore) query.set('before',String(motherBefore));
    const response=await apiFetch('/admin/authorization-ledger?'+query,{cache:'no-store'});
    if (!response.ok) throw new Error(dashboardError(response.status));
    const data=await response.json();
    if (!append) list.replaceChildren();
    (data.decisions||[]).forEach(d => {
      const card=document.createElement('article'); card.className='settings-card';
      const title=document.createElement('h3');
      title.textContent=(d.status==='allowed'?'Action allowed':'Action blocked')+' · '+String(d.agent_id||'Unknown agent');
      title.style.color=d.status==='allowed'?'var(--ok)':'var(--danger)';
      const detail=document.createElement('p'); detail.textContent=String(d.operation||'')+' · '+String(d.tool_name||'');
      const reason=document.createElement('p'); reason.textContent='Reason: '+String(d.reason||'Not provided');
      const time=document.createElement('small'); time.textContent=String(d.timestamp||'')+' · Decision #'+d.ledger_sequence;
      card.append(title,detail,reason,time); list.append(card);
    });
    motherBefore=data.next_before;
    message.textContent=list.children.length?'Decisions recorded before protected actions.':'No decisions have been recorded for this workspace yet.';
    document.getElementById('mother-more').hidden=!motherBefore;
  } catch(error) {
    if (!append) list.replaceChildren();
    message.textContent=error.message || 'Decision history is unavailable. Please retry.';
    document.getElementById('mother-more').hidden=true;
  }
}
