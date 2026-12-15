use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelroLevel {
    None,
    Partial,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFeatures {
    pub nx_or_dep: Option<bool>,
    pub pie_or_aslr: Option<bool>,
    pub relro: Option<RelroLevel>,
    pub stack_canary: Option<bool>,
    pub high_entropy_sections: usize,
    pub rwx_sections: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub virtual_address: u64,
    pub permissions: String,
    pub entropy: f32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    pub symbol: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryDetails {
    pub format: String,
    pub architecture: String,
    pub bitness: u8,
    pub endianness: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    pub is_pie_or_dll: bool,
    pub security: SecurityFeatures,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<String>,
}
