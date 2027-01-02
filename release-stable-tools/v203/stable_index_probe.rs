use miniroute_update_core::{AcceptedFloor,UpdateVerifier,Version};
fn main() {
    let mut args=std::env::args_os().skip(1);
    let bytes=std::fs::read(args.next().expect("index path")).expect("index bytes");
    let previous=std::fs::read(args.next().expect("prior signed index path")).expect("prior bytes");
    let verifier=UpdateVerifier::production().expect("production verifier");
    let old=Version::parse("2.0.2").unwrap();
    let installed=Version::parse("2.0.3").unwrap();
    let baseline=verifier.verify_index(&previous,old,None).expect("previous authenticated index");
    assert_eq!(baseline.floor().version_label(),"2.0.2");
    assert_eq!(baseline.floor().sequence(),3);
    let offered=verifier.verify_index(&bytes,old,Some(baseline.floor())).expect("signed stable patch");
    assert_eq!(offered.floor().version_label(),"2.0.3");
    assert_eq!(offered.floor().sequence(),4);
    assert!(offered.update().is_some(),"2.0.2 must be offered the patch");
    let same=verifier.verify_index(&bytes,installed,Some(offered.floor())).expect("same authenticated index");
    assert!(same.update().is_none());
    assert!(verifier.verify_index(&previous,installed,Some(offered.floor())).is_err(),"sequence rollback rejected");
    let future=AcceptedFloor::from_persisted(5,"2.0.3",&"00".repeat(32)).unwrap();
    assert!(verifier.verify_index(&bytes,installed,Some(&future)).is_err(),"higher floor rejected");
    let mut tampered:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
    let mut sig=tampered["signature"].as_str().unwrap().as_bytes().to_vec();
    sig[0]=if sig[0]==b'A'{b'B'}else{b'A'};
    tampered["signature"]=serde_json::Value::String(String::from_utf8(sig).unwrap());
    assert!(verifier.verify_index(&serde_json::to_vec(&tampered).unwrap(),installed,None).is_err(),"tampered stable signature rejected");
    assert!(Version::parse("2.0.2-preview.8").is_err(),"preview not stable");
    println!("MR_STABLE_NATIVE_INDEX_VERIFIED");
}
