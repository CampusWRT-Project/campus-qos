use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, LruHashMap, PerCpuArray},
};
use qos_common::{
    BankConfig, ClientPolicy, ClientState, FlowClock, GlobalClock, GlobalState, LimitClock,
    MediaEntry, PolicySelector, Reasons,
};

// NO_PREALLOC hash updates replace nodes under RCU. In particular, a removed
// client clock cannot be recycled under an in-flight packet from an old bank.
const NO_PREALLOC: u32 = 1;
#[map]
pub static POLICY_SELECTOR: HashMap<u32, PolicySelector> =
    HashMap::with_max_entries(1, NO_PREALLOC);
#[map]
pub static GLOBAL_CFG_0: Array<BankConfig> = Array::with_max_entries(1, 0);
#[map]
pub static GLOBAL_CFG_1: Array<BankConfig> = Array::with_max_entries(1, 0);
#[map]
pub static CLIENT_POLICY_0: HashMap<u32, ClientPolicy> =
    HashMap::with_max_entries(256, NO_PREALLOC);
#[map]
pub static CLIENT_POLICY_1: HashMap<u32, ClientPolicy> =
    HashMap::with_max_entries(256, NO_PREALLOC);
#[map]
pub static PORT_POLICY_0: HashMap<u32, u8> = HashMap::with_max_entries(256, NO_PREALLOC);
#[map]
pub static PORT_POLICY_1: HashMap<u32, u8> = HashMap::with_max_entries(256, NO_PREALLOC);
#[map]
pub static MEDIA_MIRROR_0: HashMap<u32, MediaEntry> = HashMap::with_max_entries(256, NO_PREALLOC);
#[map]
pub static MEDIA_MIRROR_1: HashMap<u32, MediaEntry> = HashMap::with_max_entries(256, NO_PREALLOC);
#[map]
pub static LIMIT_CLOCK: HashMap<u32, LimitClock> = HashMap::with_max_entries(256, NO_PREALLOC);
#[map]
pub static CLIENT_STATE: LruHashMap<u32, ClientState> = LruHashMap::with_max_entries(512, 0);
#[map]
pub static GLOBAL_CLOCK: Array<GlobalClock> = Array::with_max_entries(1, 0);
#[map]
pub static FLOW_CLOCK: LruHashMap<u32, FlowClock> = LruHashMap::with_max_entries(4096, 0);
#[map]
pub static GLOBAL_STATS: PerCpuArray<GlobalState> = PerCpuArray::with_max_entries(1, 0);
#[map]
pub static REASONS: PerCpuArray<Reasons> = PerCpuArray::with_max_entries(2, 0);
#[map]
pub static GAME_PPS: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);
#[map]
pub static GAME_SEC: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map]
pub static PACKET: PerCpuArray<core::mem::MaybeUninit<crate::packet::Packet>> =
    PerCpuArray::with_max_entries(1, 0);

#[map]
pub static CONFIG_COPY: PerCpuArray<BankConfig> = PerCpuArray::with_max_entries(1, 0);
