pub mod table_proto;
pub mod wire;
pub mod xml_proto;

pub use table_proto::{encode_resource_table, encode_resource_table_with_framework};
pub use wire::ProtoWriter;
pub use xml_proto::{
    encode_bundle_config, encode_manifest_xml, encode_manifest_xml_with_symbols,
    encode_manifest_xml_with_symbols_and_framework, encode_xml_resource_proto,
};
