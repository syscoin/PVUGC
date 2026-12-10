const assert=require('node:assert/strict');
function capabilitiesFor(capabilities, network, chain) {
  return capabilities && chain && capabilities.network === network &&
    capabilities.chain.genesisHash === chain.genesisHash && capabilities.chain.era === chain.era
    ? capabilities : null;
}

const chain={genesisHash:'12'.repeat(32),era:'legacy-v3'};
const caps={version:1,network:'testnet',chain,operations:['updateService']};
const staleFixture={version:1,operation:'updateService',transactionHex:'unsigned'};
assert.equal(capabilitiesFor(caps,'testnet',staleFixture.chain),null);
const realRequest={...staleFixture,chain};
assert.equal(capabilitiesFor(caps,'testnet',realRequest.chain),caps);
assert.equal(capabilitiesFor(caps,'mainnet',realRequest.chain),null);
assert.equal(capabilitiesFor(caps,'testnet',{...chain,genesisHash:'13'.repeat(32)}),null);
assert.equal(capabilitiesFor(caps,'testnet',{...chain,era:'pq-v4'}),null);
assert.equal(capabilitiesFor(null,'testnet',chain),null);
console.log(JSON.stringify({tests:6,all_pass:true,stale_browser_fixture_disables_signing:true,matching_chain_control_allows_signing:true,scope_mismatch_rejected:true}));
