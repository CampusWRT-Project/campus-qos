// Place beside the actual Guard modules in a throwaway mount namespace.
import { record, qos_evidence, admission } from './evidence.uc';
import { reconcile } from './admission.uc';

let r = record('/tmp/campus-qos/receipt.json', 4096);
let b = { ...r, ifindex: 2, qos: true, offload_mode: 'strict', ecn_policy: 'qos_managed' };
let q = qos_evidence(b);
if (!q) die('QoS serializer rejected');
print(sprintf('%J', reconcile(admission(b, q, true), b, q, true)));
