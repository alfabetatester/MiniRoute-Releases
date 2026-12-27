// Uses the exact production verifier and key from the reviewed private Android source.
use miniroute_update_core::{AcceptedFloor,UpdateVerifier,Version};
fn main() {
    let path=std::env::args_os().nth(1).expect("index path");
    let bytes=std::fs::read(path).expect("index bytes");
    let verifier=UpdateVerifier::production().expect("production verifier");
    let installed=Version::parse("2.0.0").expect("stable version");
    let verified=verifier.verify_index(&bytes,installed,None).expect("signed stable index");
    assert_eq!(verified.floor().version_label(),"2.0.0");
    assert_eq!(verified.floor().sequence(),1);
    assert!(verified.update().is_none(),"current version is not an update");
    let same=verifier.verify_index(&bytes,installed,Some(verified.floor())).expect("same authenticated index");
    assert!(same.update().is_none());
    let future=AcceptedFloor::from_persisted(2,"2.0.0",&"00".repeat(32)).unwrap();
    assert!(verifier.verify_index(&bytes,installed,Some(&future)).is_err(),"sequence rollback rejected");
    let mut tampered:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
    let mut sig=tampered["signature"].as_str().unwrap().as_bytes().to_vec();
    sig[0]=if sig[0]==b'A'{b'B'}else{b'A'};
    tampered["signature"]=serde_json::Value::String(String::from_utf8(sig).unwrap());
    assert!(verifier.verify_index(&serde_json::to_vec(&tampered).unwrap(),installed,None).is_err(),"tampered stable signature rejected");
    assert!(Version::parse("2.0.0-preview.8").is_err(),"preview not stable");
    println!("MR_STABLE_NATIVE_INDEX_VERIFIED");
}
