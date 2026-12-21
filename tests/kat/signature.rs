// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests for the `ML-DSA` key and signature wire forms
//!
//! The suite mints the fixed-seed `ML-DSA`-65 key of the known-answer
//! suite and binds its secret wire, its public wire, and the signature
//! wire the provider signs over one fixed challenge. The `ML-DSA` sign
//! path derives every byte from the seed, so a changed scheme, encoding,
//! or signature format rewrites the constants in one reviewed regen run.

use multi_codec::Codec;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::provider::CryptoProvider;
use provenance_log::proof::Purpose;
use provenance_log::provider::allowlist;
use provenance_log::provider::{PlogProvider, ProviderError};

/// the fixed seed of the known-answer key
const SEED: [u8; 32] = [0x11; 32];

/// the fixed challenge the provider signs
const CHALLENGE: &[u8] = b"provenance-log kat ml-dsa-65 challenge";

// >>> begin auto constant secret_wire

const SECRET_WIRE: &str =
    "ba249b26000101201111111111111111111111111111111111111111111111111111111111111111";
// <<< end auto constant secret_wire

// >>> begin auto constant public_wire

const PUBLIC_WIRE: &str = "ba249224000101a00fb1f7a2c606aef9f29e79e78147e9b5221a1abdd580b279d49d5316dbccbc006c946403e3982e0d25f397c5603f36c0ac01d6aea3519674da558737ada3692feea24b032395b831a78bbf23469c2a9ffd2cb964c9cd9e3451845ac575f183dc207bb3256d4ec1c67eb4296e22e8d7df0ad9f2236f04186e06b7e7b3fb7ddfcaaba0c6d615cf74736cb103e37de2c4f79214c1adfa985d50cd144d7686e2e428706a5c83261b43fa100a8c4471f33b584c63693a815b49899acff9dfb1461e80689284355f9221fb15b414e60a34d10cb493b84395f75c00bc8569998ebec235546cbf05796ed21babaca5f06954c2a241bbeccef2d252b9c0829ebfe55470d89c27f642c433cce3c8360e63a00fd374208b98f42cdecf11c615895ea9dc1cf32461f47786e75651e83edd40f1e49a46114ea012e2afc09b6b132c3f64ed0105e1920ac5685e166b11b6affbf22482cf19c7c83a757025dca619a6bc12c2d4cab5f1d3a0eebdf901b118148c0450da1d3d10e71134dce059019f9daf64b5e8581afe8a2855265a616cbafc17bd9f9748ae8227672bd3bc60d3b696cffa8ae2f035d16a45792b0e01abc5aa646afb229ae7b4cc1f2efb1cf3cd8deaf03e84ae1cb3788baec9aee1ee3b7abac2598ab1e4c01a247352a3f50ec69a2e3507cc34ff291e7f5c9102900c8dd3d3fb0cc5bef2aff14305b297845bf1100a3e32d5c15172e23fd1cbf170dbf852912996dd45309e3c29a2dd17dd2cf975a8fcea46a2502ebdf951b7d0472ec310b974bb6533ccb45afee8179d8aee71b984ecb4d60d8d5d144e9158333a0437ae93307b81a841b0699e450697d43152c262b28cd9a008c73b2a992ffe63f7e1946614ae637db40f1424f8f435bbc0be450b3f2a64b7c4932d41bc6a1d4d646f11cadcf605ce503a372104425b816074081c4bd6ebb4a8b7703fd5d934770f064137cbc1eed2d1b0c030baae907230143b7eac2b3c472c164430b9d96e289bb0b5ec40cd0f8aa2ae1337c6e3b21f2b47615c23918e17e826f633450dfeef67b9570184430cd86e0243abc13dec38841e80c4cadd825dfce38a43d7b272d2ec4b8ac1c7faf09473979e8a1dad24f6240bfb7f803ca22215dec88b0f5f558bebd6dfd0a5812f2e8c90b1552d48dac05cf6d53cc9d7ade44fc37f50f1f9ff7433789eae78822e5b6c80bbc8fc91892c15dd8cf2f020899a0fa7b7e0e52f146a060b87da0f25be2e53c7bfa1ef263d6ff0953df957728ff596b402072026dd0aa2ca4ae3894a3adb4a93749394e5a6e22102ed7df14c20584f0da1cfbf92a0329e860378133b6c2c4f46e17874eb9424ac84b83d5e6ce8a8b1625949c8449892bc83659120e0292ccb40dcb6ae7ebe4e4901871ae023d7456f495f9d5c26f33c4382ad5431a2bb69102a1571c88d4b24a23d89c64efbe9d5894b51116bb1548f4648ae2a46dd71f602c71c72595735d558db8170391229b9c44f1a081e40f112f822fffede1c9561fe388cbea280eda00841c54a5942f3094b06941f55ccf425da6ed476a725417d8325b93ba3b7529044080a434fe7a42b130eefc198701912ce6665d22d121139e862467cac796a2125a7720ac0acde765fa7244337809942b3516096c4f2a08cc8fdd19a650e8ab7403761671d4e468437e25baccb5b50c63e7b05851d08d19ed43d7818de1c19a78bcd18fef648848d0f586b708ea6e50f2ef14706d78aabffa313cb936fc0b8a70addb5dfde0a2383179af005c0348dd8018e989b39011b93db23f8c799f6d03c621c97da8d1c687db7abf2899fcc46bb8d3ea160f1b45392b0447723b4737332d3aa65c2b37dfe87cb83961152741b8cf1a332e41012e0cd180f33829e61003504270ca709cbd3c2da126cd7ae9eda29f55f1cf32ea4e95e6b12ebd5a6c78873baae0144d5df14833dfd7b726f7d7350a237b237214709eb82e0096281c1bfc096ce5c55749107928623d8ba9c1f22b1e5ee17aa824b876f490f5c0c5a007bc67c40d748630a4a064efb6566e12a597dfbf42c49a78813d348f259aa2694f1bfabf3a56cd0700c0cc76c7141ab4ded3ef1d35aa1730c3bdcfcb76e66bdb03311d4aca5cee9b2b4be3f17181909fac41f84694b60d3060616b0d3a6384dd15a6b3266544a36f2feaa366b7e9484ec2144a5851304b0378c0d7201ac1d7dccdb239474cdf745235ddc79ecce8b93a70ff3061e57c3142202e6f8ba4920f6e41641c3ebe9e71d6e90348efbf0a216f171afda8e31e2f1124c0d1d553fb5fa6bade8be22e50ae42a96e9c46eb63d4b1a8f97d90beb5b0bb3dc365539bfcd7cf5e736165498b6829ea39e0906950f2e6459e279f08d7004caf4b83fdbc51245da3b806a2fa817253e3951597d20d9586191d8f04e1360d5bac1a8a75f940b1c8061d32391a79440b16ea54ebb9c7ec365e2ee2f74ccd8b098674ce4e2c569f2fc02c62e61358b6b349cec13ff18f00112a4a1f86476886ae4389f370319b9a96e45266a185b26cf693de01e96379e0f5b7bd1ff478feab6c77d5d8f3a2febfb1d5a478c15697768e2417630f4891f9beed4290d66c9b312a92bd1a6f50f646207c4cfa58fc00afcb5f008c616b808411b47e03d94d84fc85d802ae9b6aa60c7b7779e0ee95d06b437972b4a5b94bb66ea2c01f68de7a3bfa60526bc55300ec2352452344e899243a62c1e45b0bfa8c21599c13a6337ecca74181eba4d141fb744a61bb68050602877cf0c867b";
// <<< end auto constant public_wire

// >>> begin auto constant signature_wire

const SIGNATURE_WIRE: &str = "b92490a6c006000100ed19473c5fd7b3bdc47d8eca36f24fb47abe49047dc3e8f9b7026f767762586182fca863ae017b5e87c96d9357698b0846cb7715d1afe6cf838d48938095d6b6a17cef83171d4c07b082bea31e8bb71886e61b8b833d162dca9283708cb559f284d60035d69225dc380c4953deefda4d3c36777c592dbf44c8eee943d37caa9e3bf19b82fe07792fab20d704cbf93a718c853746d5e268ecc93ca708be052dd88dcf2e31cbbaf1143f00d55e56bb386336152d35f17d0f5deb0976ab31a476b276c6800b67963b67f7aa5f62c02fafd4339c4293192fb3d351af786980456415ca344717c40718d6472bfaa5e63be14ece9c2e595fb8ab54cc81d89602565af88e06f868ae8e0950ebf9168334d95b7e310f13613e089d70367ae8c69171ead10e8aef7c61285bfd832c5dcbdf151c0b3fb27025f7008d9c79efa13198560a6eae1d16cabe475125fb7391f7d8189f0eabc11df71c12c3220a1864176598686e33d5d37d806357474ffa13f7b39d1a19588e792d04039c063f79011a8582c6d787b2f304b3cee3f9980ab99df2a55f3d7690873f05573457ededdc4858716c37f95bd43f04cb7dc1e8056a3b6923f9a6168974b1cdf745cae7f13f5b2bf839a8725b75aaa9cf7f924f9004d93100e6a848882cc5189476c871c8a9d26c1099ffad13c00b2bb926e6adaa557feffa36b330ac8525f2c4042144393de276355ecbe14c77ea729ed9ee51e4059eaf14ff45c7689630b7637ce77e09581f04cbccce644f0693f405d642996e05dca6f351f53292e1a90415b5ec1fa85b27ba45127351b8bc382c4ad1a0ab29d4ec291ee15d8b2de8b9d3460f3c5d20d2a09c684e7ad00985e8f2ce39f14efdde5df14f0e9059e268e913f4cad475901723f43e1401bf9c146502f82ce5e8d6a29527c4ee5c3eefdb2302e05a47414c9d41f928c9e0e5bb3b8f1ae3d1e6478dd09a6545c52f598c7a74f72004340ce1d90e65f782a05789045bc409d6a280574c0fb3cbf3269bf92415284e74ba381e911813332869f9535af1e978b0b20060f1a05ec78365aa4a373b506011e41af7855349accbdc322dcc276b16df2c15a2517bf985cc44ac126501c7eb3e273a37f26e8c940ee231afd2bd3f3274928c10cc263f39123d2208dfbc91b2e2fe03ca9b1646eb11d285b496347bcfdbf9f4c3210cffacbc4d0787111e9fe979c2bef0986b6133fabd3b02c55eb7809597f3e087b755d1b08395a2caf36b07e16b7ffd58f3dbc98f20f99160eb492ecb854f4600a9eb7cfe12ed969c0a7c1d595ca70c8d4ba3be0d70bb87378afa0a795ced1da0db03651f8a6fc04105f388d51f8e2729b0fae5fbcee7ea0cb929bde2dc5ba2a2d7c7238773a7c83e8d6a9e925c9e7716e55bf0ee0ea4b4718a6961d310cc1cd4e08e8db85af17a05a9f0b9726e7adcff6595fc5c05ca8be5982bdf204f4691c2a0108412dba70694183ef495b3c8c87181fd10f93058277e6c059fab9bba16ca8ae8fe795b32c052b4894ac95f63aaa5982a488127c23c9b028cfb13b6ad353fb99e677a1bc728fdc1b8517e46cd77edf2bb2d66d1ed67884e697b716420bd578e49e5b3ac8a1444608453066bc57b529cbe5be11e07e046fc454794e3128aa5fbee1b44ae00dcf775ec95f8d2795868a78b83a2dfb494f1eb967771da80e9f11d4a37bcca64f262c9dd6c16b8c575c349c0ddbad4a85821f38c6532f493137e78126d593bc461001e6df031f2f2d8737cc5dab71e13358f1e2354337128bb5ed9f16296579d6ea71fccda850fcb60e8df8b07aa899d59274083f37e1936cf5bdf712eb1394d201acc82c1f6933015f23929052d2056fa688b7f2aa1fe85860c7a5d231f2699a7635f725d5806f15d9435edddb42166515a7ea7a4a63293bf5b0cc3fd19021165a6f73edec52000a525806353c34a9b7d5a2c8b4bb663bb9f58f21054fa32b11591a306ea9e94929fd2899a04ef607930431e7deac495b2c4d5f6041bce498e56f436aadae0b5c9c72ad0171feac9484a33cf9d5dc86c0b80bb9f8bfd9204db94499cad09a5ee70a97873ab5842840c689b196a981815ddf09c8edb4aaefb82e1db07ba5b797f1dccf125c3eaaf5b55ea3baa32078142c7edee9642144fad6a621c4ff0db423b123256a46007da8cb3fc31c83b51332f97b4c058ebd2c84b1c11d1fbbb89d5d7458e0f96b78bef9eed5c687c2c9e0d604d882a5b81f054b4119ef22cc1aa89263c20bcd9bb19d723178024ea125bb6bc99bb070918f3c1590f2a2fbec32d7345d2a8ef29b0554953764156c8e0bfd32e3294b0e1e26c26bf0c01bfef837a5ef1e4192a46dd41b235f48b9db98a234480d74a12767d44ac7afb6e8af98d30060f9159aeed7626be93602a7765f0c2fdc6767064e48207b858de41c1fb5b89b1bf077352d7bb80f6cfab847afa4cf304f7113ab341063e06f947020d8903a17527795af4286bf3cc35ce749d946ecd2d134004bb60f707464125feb29a236a0d0d4c07f579e5a08357a77027c682fc071d3d0425fc312a3a198c5102f6160a98c59d8e280d25aa487adb48929f4b28640d163dfc7e25771da9e6359923dbc81564bd883f215232c956f7fd2c98480011b6dbeb4ce51abb0aafd733fea2b0c5ba9823b0277c501f0f4e0bab2467e423c3164158d00f6e9cc04fbee9f88b1ca715150d785fa2fdd9982dc92ecef19aca27d38d18ac8d550d057be9479a6fd1e7a53e8d10c92addd31993233b22c7dd3f2f1ed8ce0044eb35518c1025129a65cca6cfdd2d4b28e28b60d2fc10a0371a933733522bff491575d7fe6f3ee93d17376bc09a9e6cc0c6ebc567de148ca673a0358ac36631bc6418b419f5bd877d7f267050248d55bc6759d4ea91ae2df4fbcce4aeb43c839425443efcdf031acc0660c6fdc2a619772bf58ebcb217cc1944f8b602e7b0ac2e584ee14bff11686121ad667cbc7ac8ad4b3a695503aa9b749b37c0bd5fe82ec90a72a5344b0538b085e16d118c43b81d1e49ec81c90cb29cfaac49b8f2cda154a78e15783114961d2f49e43e53743d4cb5df7ba9293dcd300859f1447535bc2004d55c0e59d824a6e3614e7c158b550c5762a923799df8be57f3792613a189ce6ec42f66789e2957274be15c73a8b46ce070c25d6712237994ec31390d3366365315cca1fc6a5d6af0d66eea2d000c1c70515eb504d7aa1d7399257876693c3d8de4b1d6516a718b04ad3ffae3a3e3aeb67de03e118f342e5c629ad5ee82f98354367ca1c0e40bb4e3ee4fd4cbfe16de4a02c8e58c52ada2fc3097eb729c314b30e6bbe22464f2aad32e10f35f2cbfbc983b4496138522767259925c916d9341f4fa452f1d1d754fd6d0e65cc9f9ee98a36a9a02b65278ff9c4fecda8e1ea39a5f8c78606e732dac28e60aa24adcd4aa175c34cae63ba83b1bc8a33c0309ee4ed8ab2f40c83831ebd1b8b5c580df2494f7521ba3a8817dd598700677387cb53edff0f7376d89c0713e25df1377df2421ae74d150d57caad5571c526f88bf8d0efc9d5d275d759d00eb9bde0a8ad12338bf1ccb8d9ebe287b50c64eadf4ae1ff7ec16e717212304108b69c072e79e24a025495026a8b6f5583dd347bf96ffa7719d3d8899971e0409043339fa3d1c760f2084754b021b536c2279877190c557102b4f2235bc130dd0a5178c81e1ed7abad0b72b4cce8942a440a39e5840ed8f6db121ccc58ec60405195eb805d42f08777ac6eaa6d1db0d60a64f667474008fe6dc97a2ac6c0c1591aa26c2d618a85180e49038215ab54eaf9fbf2802978506412e808f4658ac1abe3a151274a0a9d7366c300d96cd25f3830131acea096402992ff75021d5f1fcb51867269cbcf5f100a2a9d1951091e405a26e83e2c67635c597c67a87a63122d9e454b53bde0f2c1d0e1d847e391f48b77157752f5de5ef0bb861638554e2621936c58c5592b7bcc62c7251a6f3975472d01331c013b8d6bf8a779c168109f428b867dd801f98971fa1e7a3d39159e8f8a467c161c5df92ceef96e1047628fdae89da72857c3adfb1f88d6b515c5b093bc69e306e2f68a04071e68e3d625959436b7470324882b70eaa67e804fd9d10ba43dc08da7da8139d93b41aa8c556d5e04f531dcf141f51e2671b10df44566c71cb750625150194c119bf2043f70752ab078460f4c2bffa39b23c2520299ba390876578d9af7f7d0bc25fc3263728c9e34a1356b9fcf9745cb2b12a826836d54ca528b9bc8aa3dd2b462473ad8a14194d488a7f4aec6868734c33684e6ca38e5fa1048bbabd7a7b0c984c2c6752d095d0d6e45048a0ffe02aeb171211a12fc3155db1d479b588d6e6e97a5f5ade374c9502ad912b2f5dcfa3fdbfcfa906fd963efda5012193777dfa4ea7351816ea6b6b915dfc14dfce60769f8772cd348e53f82d6010d6ad046aa9ab3b3ed7b307012e7297edbda290ce5918b07815806987e4d388a57af6567fb6c5f03f9bcccdec512c7e7c1fe4a10d51ee5d4976c501d8a08abedec2a1d920d6933cd478477a28566c2dd8d19739696a099b219126d9be5789803f8f15ba4702cb1a728ba4d732424c60648a9ca5c4e15cafed558d93dce1fc014d90425072d11058789ea4b800000000000000000000000000000000000000000000000a0d13161a20";
// <<< end auto constant signature_wire

/// the lowercase hex form of one byte string
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// the known-answer key over the fixed seed
fn key() -> Multikey {
    KeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&SEED)
        .try_build()
        .expect("the known-answer key mints")
}

/// the canonical public-key bytes one secret key derives
fn public_bytes(secret: &Multikey) -> Vec<u8> {
    let public = ViewBuilder::new(secret)
        .conv()
        .build()
        .expect("the public key view dispatches")
        .to_public_key()
        .expect("the public key derives");
    Vec::from(&public)
}

/// the secret, public, and signature wires of the known-answer suite
fn wires() -> (String, String, String) {
    let key = key();
    let handle = public_bytes(&key);
    let secret = hex(&Vec::from(&key));
    let public = hex(&handle);
    let provider = PlogProvider::new(Purpose::EventAuthorization, Vec::from([key]));
    let signature = provider
        .sign(&[], CHALLENGE, &handle)
        .expect("the provider signs the fixed challenge");
    (secret, public, hex(&signature))
}

/// the recomputed known-answer constants, in span order
///
/// The regeneration harness includes this file as a module, and the
/// standalone target of the file compiles the function unused.
#[allow(dead_code)]
#[must_use]
pub fn auto_constants() -> Vec<(&'static str, String)> {
    let (secret, public, signature) = wires();
    Vec::from([
        ("secret_wire", secret),
        ("public_wire", public),
        ("signature_wire", signature),
    ])
}

#[test]
fn the_seed_binds_the_pinned_wires() {
    let (secret, public, signature) = wires();
    assert_eq!(secret, SECRET_WIRE, "the secret wire pin holds");
    assert_eq!(public, PUBLIC_WIRE, "the public wire pin holds");
    assert_eq!(signature, SIGNATURE_WIRE, "the signature wire pin holds");
}

#[test]
fn the_provider_checks_the_pinned_signature() {
    let key = key();
    let public = public_bytes(&key);
    let signature = hex_to_bytes(SIGNATURE_WIRE);
    let provider = PlogProvider::new(Purpose::EventAuthorization, Vec::new());
    let passed = provider
        .check_detached_signature(&[], &signature, CHALLENGE, &public)
        .expect("the check runs");
    assert!(passed.passed(), "the pinned signature checks");
    let tampered = provider
        .check_detached_signature(&[], &signature, b"a foreign challenge", &public)
        .expect("the tampered check runs");
    assert!(
        !tampered.passed(),
        "a foreign challenge rejects the pinned signature",
    );
}

#[test]
fn the_provider_gates_the_known_handles() {
    let key = key();
    let public = public_bytes(&key);
    let provider = PlogProvider::new(Purpose::EventAuthorization, Vec::from([key]));
    let challenge = Vec::from(CHALLENGE);
    let signature = provider
        .sign(&[], &challenge, &public)
        .expect("the provider signs the known handle");
    let unknown = provider.sign(&[], &challenge, b"a foreign handle");
    assert!(
        matches!(unknown, Err(ProviderError::UnknownHandle)),
        "an unknown handle rejects: {unknown:?}",
    );
    let foreign = provider.sign(&[], &challenge, b"not the wire form");
    assert!(
        matches!(foreign, Err(ProviderError::UnknownHandle)),
        "a foreign byte string resolves no key: {foreign:?}",
    );
    drop(signature);
}

#[test]
fn the_ml_dsa_codec_authorizes_for_both_purposes() {
    for purpose in [Purpose::EventAuthorization, Purpose::KeyPublication] {
        assert!(
            allowlist::authorize(purpose, Codec::MlDsa65Msig),
            "the ML-DSA signature codec authorizes for {purpose:?}",
        );
    }
}

fn hex_to_bytes(pinned: &str) -> Vec<u8> {
    (0..pinned.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&pinned[at..at + 2], 16).expect("the hex form parses"))
        .collect()
}
