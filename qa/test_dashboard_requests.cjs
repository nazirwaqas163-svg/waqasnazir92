const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const context = vm.createContext({URL, URLSearchParams});
vm.runInContext(fs.readFileSync('frontend/ux.js','utf8'), context);
const request = context.dashboardRequest;

test('public health and tenant requests never receive admin credentials', () => {
  assert.equal(request('/health', {}, 'org-key', 'admin-key', {org_id:'a'}).headers['X-Admin-API-Key'], undefined);
  const r=request('/v1/registry/agents', {}, 'org-key', 'admin-key', {org_id:'a'});
  assert.equal(r.headers['X-API-Key'],'org-key');
  assert.equal(r.headers['X-Admin-API-Key'],undefined);
});
test('scoped admin requests carry the correct organization', () => {
  const r=request('/admin/authorization-ledger?limit=50', {}, null, 'admin-key', {org_id:'a'});
  assert.equal(new URL(r.path,'https://test.invalid').searchParams.get('org_id'),'a');
  assert.equal(r.headers['X-Admin-API-Key'],'admin-key');
  assert.throws(()=>request('/circuit-breaker/open',{method:'POST'},null,'admin-key',{org_id:'a'}));
});
