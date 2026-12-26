use super::values_parser::ResourceTableIr;
use anyhow::{bail, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResourceSymbols {
    pub types: Vec<String>,
    pub id_map: BTreeMap<(String, String), u32>,
    pub string_values: BTreeMap<String, String>,
    /// Maps `(res_type, qualifier, base_name)` -> APK relative path (e.g. `res/drawable-hdpi/ic.png`).
    /// `qualifier` is `""` for unqualified folders like `drawable/`.
    pub file_resources: BTreeMap<(String, String, String), String>,
    /// Full multi-config `values*.xml` and file resource IR (styles, colors, dimens, plurals, arrays, attrs).
    pub table_ir: Option<ResourceTableIr>,
}

impl ResourceSymbols {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_symbol(&mut self, res_type: &str, name: &str, id: u32) {
        if !self.types.iter().any(|t| t == res_type) {
            self.types.push(res_type.to_string());
        }
        self.id_map
            .insert((res_type.to_string(), name.to_string()), id);
        if let Some(ref mut ir) = self.table_ir {
            if (id >> 24) == 0x7f {
                ir.public_pins
                    .insert((res_type.to_string(), name.to_string()), id);
            }
        }
    }

    /// Returns the 1-based resource type ID (`(id >> 16) & 0xFF`) assigned to `res_type`, if known.
    pub fn type_id_for(&self, res_type: &str) -> Option<u8> {
        if let Some((_, &id)) = self.id_map.iter().find(|((t, _), _)| t == res_type) {
            let tid = ((id >> 16) & 0xff) as u8;
            if tid > 0 {
                return Some(tid);
            }
        }
        if let Some(ref ir) = self.table_ir {
            if let Some((_, &id)) = ir.public_pins.iter().find(|((t, _), _)| t == res_type) {
                let tid = ((id >> 16) & 0xff) as u8;
                if tid > 0 {
                    return Some(tid);
                }
            }
        }
        None
    }

    pub fn get_attribute_id(&self, name: &str) -> Option<u32> {
        self.get_resource_id("attr", name)
    }

    pub fn get_resource_id(&self, res_type: &str, name: &str) -> Option<u32> {
        if let Some(&id) = self.id_map.get(&(res_type.to_string(), name.to_string())) {
            return Some(id);
        }
        let normalized = name.replace('.', "_");
        if normalized != name {
            if let Some(&id) = self.id_map.get(&(res_type.to_string(), normalized.clone())) {
                return Some(id);
            }
        }
        if let Some(ref ir) = self.table_ir {
            if let Some(&id) = ir
                .public_pins
                .get(&(res_type.to_string(), name.to_string()))
            {
                return Some(id);
            }
            if normalized != name {
                if let Some(&id) = ir.public_pins.get(&(res_type.to_string(), normalized)) {
                    return Some(id);
                }
            }
        }
        None
    }

    /// Returns the default (unqualified) file resource path for `(res_type, name)` if present,
    /// otherwise the first qualified variant in deterministic key order.
    pub fn get_file_resource(&self, res_type: &str, name: &str) -> Option<&str> {
        if let Some(p) =
            self.file_resources
                .get(&(res_type.to_string(), String::new(), name.to_string()))
        {
            return Some(p.as_str());
        }
        self.file_resources
            .iter()
            .find(|((t, _q, n), _)| t == res_type && n == name)
            .map(|(_, p)| p.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceIdentifierReference<'a> {
    pub name: &'a str,
    pub ty: &'a str,
    pub package: Option<&'a str>,
}

impl<'a> ResourceIdentifierReference<'a> {
    pub fn attr(name: &'a str) -> Self {
        Self {
            package: Some("android"),
            ty: "attr",
            name,
        }
    }

    pub fn id(name: &'a str) -> Self {
        Self {
            package: Some("android"),
            ty: "id",
            name,
        }
    }

    pub fn parse(orig: &'a str) -> Result<Self> {
        let is_attr = orig.starts_with('?');
        let s = if let Some(stripped) = orig.strip_prefix('@') {
            stripped.strip_prefix('+').unwrap_or(stripped)
        } else if let Some(stripped) = orig.strip_prefix('?') {
            stripped
        } else {
            bail!("invalid reference {orig}: expected `@` or `?`");
        };

        let (descr, name) = if let Some((d, n)) = s.split_once('/') {
            (d, n)
        } else if is_attr {
            if let Some((pkg, name)) = s.split_once(':') {
                return Ok(Self {
                    package: Some(pkg),
                    ty: "attr",
                    name,
                });
            } else {
                return Ok(Self {
                    package: None,
                    ty: "attr",
                    name: s,
                });
            }
        } else {
            bail!("invalid reference {orig}: expected `/`");
        };

        let (package, ty) = if let Some((package, ty)) = descr.split_once(':') {
            (Some(package), ty)
        } else {
            (None, descr)
        };

        Ok(Self { name, ty, package })
    }
}
