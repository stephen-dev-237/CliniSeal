import {check,hash} from './core.js'
export const policies={
  exact:{mode:'exact',fields:[{code:'1558-6',unit:'mg/dL'},{code:'4548-4',unit:'%'}]},
  range:{mode:'range',fields:[{code:'1558-6',unit:'mg/dL'}],min:100000,max:150000}
}
export function policyFor(latest,mode) {
  check(Object.hasOwn(policies,mode),'Unknown policy')
  return {issuer:latest.issuer,subject:'PT-1042',encounter:'EN-5820',report:'R-1',
    claim:'CL-2048',recipient:'payer',purpose:'synthetic-follow-up',revision:latest.revision,...policies[mode]}
}
export function allowed(policy) {
  check(['lab','lab2'].includes(policy.issuer) && Number.isSafeInteger(policy.revision) && policy.revision>0 &&
    hash(policy)===hash(policyFor(policy,policy.mode)),'Out of scope')
}
