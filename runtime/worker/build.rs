fn main() -> std::io::Result<()> {
    const SCHEMA: &str = "../../protocol/protobuf/bunker/worker/v1/worker.proto";
    println!("cargo:rerun-if-changed={SCHEMA}");
    println!("cargo:rerun-if-env-changed=PROTOC");
    prost_build::compile_protos(&[SCHEMA], &["../../protocol/protobuf"])
}
