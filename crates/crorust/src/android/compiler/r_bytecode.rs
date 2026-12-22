use anyhow::{Context, Result};
use std::collections::HashMap;

struct ConstantPool {
    entries: Vec<Vec<u8>>,
    utf8_map: HashMap<String, u16>,
    class_map: HashMap<u16, u16>,
    int_map: HashMap<i32, u16>,
    name_and_type_map: HashMap<(u16, u16), u16>,
    methodref_map: HashMap<(u16, u16), u16>,
    fieldref_map: HashMap<(u16, u16), u16>,
}

impl ConstantPool {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            utf8_map: HashMap::new(),
            class_map: HashMap::new(),
            int_map: HashMap::new(),
            name_and_type_map: HashMap::new(),
            methodref_map: HashMap::new(),
            fieldref_map: HashMap::new(),
        }
    }

    fn push_entry(&mut self, entry: Vec<u8>) -> Result<u16> {
        // JVM constant pool indices are 1-based and constant_pool_count is u16 (max 65535),
        // so at most 65534 entries (indices 1..=65534) can exist.
        anyhow::ensure!(
            self.entries.len() < (u16::MAX as usize) - 1,
            "JVM constant pool limit (65534 entries) exceeded"
        );
        self.entries.push(entry);
        Ok(self.entries.len() as u16)
    }

    fn count(&self) -> Result<u16> {
        u16::try_from(self.entries.len() + 1)
            .context("JVM constant pool count exceeds u16::MAX (65535)")
    }

    fn add_utf8(&mut self, s: &str) -> Result<u16> {
        if let Some(&idx) = self.utf8_map.get(s) {
            return Ok(idx);
        }
        let bytes = s.as_bytes();
        let len = u16::try_from(bytes.len()).with_context(|| {
            format!(
                "JVM CONSTANT_Utf8 exceeds 65535 bytes ({} bytes)",
                bytes.len()
            )
        })?;
        let mut entry = Vec::with_capacity(3 + bytes.len());
        entry.push(1u8); // CONSTANT_Utf8
        entry.extend_from_slice(&len.to_be_bytes());
        entry.extend_from_slice(bytes);
        let idx = self.push_entry(entry)?;
        self.utf8_map.insert(s.to_owned(), idx);
        Ok(idx)
    }

    fn add_class(&mut self, name: &str) -> Result<u16> {
        let name_idx = self.add_utf8(name)?;
        if let Some(&idx) = self.class_map.get(&name_idx) {
            return Ok(idx);
        }
        let mut entry = Vec::with_capacity(3);
        entry.push(7u8); // CONSTANT_Class
        entry.extend_from_slice(&name_idx.to_be_bytes());
        let idx = self.push_entry(entry)?;
        self.class_map.insert(name_idx, idx);
        Ok(idx)
    }

    fn add_integer(&mut self, val: i32) -> Result<u16> {
        if let Some(&idx) = self.int_map.get(&val) {
            return Ok(idx);
        }
        let mut entry = Vec::with_capacity(5);
        entry.push(3u8); // CONSTANT_Integer
        entry.extend_from_slice(&val.to_be_bytes());
        let idx = self.push_entry(entry)?;
        self.int_map.insert(val, idx);
        Ok(idx)
    }

    fn add_name_and_type(&mut self, name: &str, descriptor: &str) -> Result<u16> {
        let name_idx = self.add_utf8(name)?;
        let desc_idx = self.add_utf8(descriptor)?;
        if let Some(&idx) = self.name_and_type_map.get(&(name_idx, desc_idx)) {
            return Ok(idx);
        }
        let mut entry = Vec::with_capacity(5);
        entry.push(12u8); // CONSTANT_NameAndType
        entry.extend_from_slice(&name_idx.to_be_bytes());
        entry.extend_from_slice(&desc_idx.to_be_bytes());
        let idx = self.push_entry(entry)?;
        self.name_and_type_map.insert((name_idx, desc_idx), idx);
        Ok(idx)
    }

    fn add_methodref(&mut self, class_name: &str, name: &str, descriptor: &str) -> Result<u16> {
        let class_idx = self.add_class(class_name)?;
        let nt_idx = self.add_name_and_type(name, descriptor)?;
        if let Some(&idx) = self.methodref_map.get(&(class_idx, nt_idx)) {
            return Ok(idx);
        }
        let mut entry = Vec::with_capacity(5);
        entry.push(10u8); // CONSTANT_Methodref
        entry.extend_from_slice(&class_idx.to_be_bytes());
        entry.extend_from_slice(&nt_idx.to_be_bytes());
        let idx = self.push_entry(entry)?;
        self.methodref_map.insert((class_idx, nt_idx), idx);
        Ok(idx)
    }

    fn add_fieldref(&mut self, class_name: &str, name: &str, descriptor: &str) -> Result<u16> {
        let class_idx = self.add_class(class_name)?;
        let nt_idx = self.add_name_and_type(name, descriptor)?;
        if let Some(&idx) = self.fieldref_map.get(&(class_idx, nt_idx)) {
            return Ok(idx);
        }
        let mut entry = Vec::with_capacity(5);
        entry.push(9u8); // CONSTANT_Fieldref
        entry.extend_from_slice(&class_idx.to_be_bytes());
        entry.extend_from_slice(&nt_idx.to_be_bytes());
        let idx = self.push_entry(entry)?;
        self.fieldref_map.insert((class_idx, nt_idx), idx);
        Ok(idx)
    }
}

fn push_int(code: &mut Vec<u8>, cp: &mut ConstantPool, val: i32) -> Result<()> {
    if (-1..=5).contains(&val) {
        code.push((0x03 + val) as u8);
    } else if (-128..=127).contains(&val) {
        code.push(0x10u8); // bipush
        code.push(val as u8);
    } else if (-32768..=32767).contains(&val) {
        code.push(0x11u8); // sipush
        code.extend_from_slice(&(val as i16).to_be_bytes());
    } else {
        let idx = cp.add_integer(val)?;
        if idx <= 255 {
            code.push(0x12u8); // ldc
            code.push(idx as u8);
        } else {
            code.push(0x13u8); // ldc_w
            code.extend_from_slice(&idx.to_be_bytes());
        }
    }
    Ok(())
}

fn write_class_preamble(
    out: &mut Vec<u8>,
    cp: &ConstantPool,
    this_class: u16,
    super_class: u16,
) -> Result<()> {
    out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x34]); // Java 8
    out.extend_from_slice(&cp.count()?.to_be_bytes());
    for entry in &cp.entries {
        out.extend_from_slice(entry);
    }
    out.extend_from_slice(&0x0031u16.to_be_bytes()); // ACC_PUBLIC | ACC_FINAL | ACC_SUPER
    out.extend_from_slice(&this_class.to_be_bytes());
    out.extend_from_slice(&super_class.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // interfaces_count = 0
    Ok(())
}

fn write_default_init_method(
    out: &mut Vec<u8>,
    init_name: u16,
    void_sig: u16,
    code_attr_name: u16,
    init_methodref: u16,
) {
    out.extend_from_slice(&0x0001u16.to_be_bytes()); // ACC_PUBLIC
    out.extend_from_slice(&init_name.to_be_bytes());
    out.extend_from_slice(&void_sig.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // attributes_count = 1
    out.extend_from_slice(&code_attr_name.to_be_bytes());
    let code_length = 5u32;
    let attr_length = 2 + 2 + 4 + code_length + 2 + 2;
    out.extend_from_slice(&attr_length.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // max_stack = 1
    out.extend_from_slice(&1u16.to_be_bytes()); // max_locals = 1
    out.extend_from_slice(&code_length.to_be_bytes());
    out.push(0x2Au8); // aload_0
    out.push(0xB7u8); // invokespecial
    out.extend_from_slice(&init_methodref.to_be_bytes());
    out.push(0xB1u8); // return
    out.extend_from_slice(&0u16.to_be_bytes()); // exception_table_length
    out.extend_from_slice(&0u16.to_be_bytes()); // code attributes_count
}

/// Single entry in a JVM `InnerClasses` class-level attribute (JVMS §4.7.6).
pub struct InnerClassEntry<'a> {
    pub inner_class: &'a str,
    pub outer_class: &'a str,
    pub inner_name: &'a str,
    pub access_flags: u16,
}

type ResolvedInnerClass = (u16, u16, u16, u16);

fn prepare_inner_classes(
    cp: &mut ConstantPool,
    inner_classes: &[InnerClassEntry<'_>],
) -> Result<(Option<u16>, Vec<ResolvedInnerClass>)> {
    if inner_classes.is_empty() {
        return Ok((None, Vec::new()));
    }
    let attr_name_idx = cp.add_utf8("InnerClasses")?;
    let mut resolved = Vec::with_capacity(inner_classes.len());
    for entry in inner_classes {
        let inner_cls = cp.add_class(entry.inner_class)?;
        let outer_cls = cp.add_class(entry.outer_class)?;
        let inner_name = cp.add_utf8(entry.inner_name)?;
        resolved.push((inner_cls, outer_cls, inner_name, entry.access_flags));
    }
    Ok((Some(attr_name_idx), resolved))
}

fn write_class_attributes(
    out: &mut Vec<u8>,
    inner_attr_name_idx: Option<u16>,
    inner_entries: &[(u16, u16, u16, u16)],
) -> Result<()> {
    let Some(attr_name_idx) = inner_attr_name_idx else {
        out.extend_from_slice(&0u16.to_be_bytes()); // class attributes_count = 0
        return Ok(());
    };
    let count = u16::try_from(inner_entries.len())
        .context("JVM InnerClasses number_of_classes exceeds u16::MAX")?;
    let attr_len = 2u32 + 8u32 * (count as u32);
    out.extend_from_slice(&1u16.to_be_bytes()); // class attributes_count = 1
    out.extend_from_slice(&attr_name_idx.to_be_bytes());
    out.extend_from_slice(&attr_len.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for &(inner_cls, outer_cls, inner_name, flags) in inner_entries {
        out.extend_from_slice(&inner_cls.to_be_bytes());
        out.extend_from_slice(&outer_cls.to_be_bytes());
        out.extend_from_slice(&inner_name.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
    }
    Ok(())
}

pub struct RClassBytecodeWriter;

impl RClassBytecodeWriter {
    pub fn emit_empty_class(
        internal_class_name: &str,
        inner_classes: &[InnerClassEntry<'_>],
    ) -> Result<Vec<u8>> {
        let mut cp = ConstantPool::new();
        let this_class = cp.add_class(internal_class_name)?;
        let super_class = cp.add_class("java/lang/Object")?;
        let init_methodref = cp.add_methodref("java/lang/Object", "<init>", "()V")?;
        let code_attr_name = cp.add_utf8("Code")?;
        let init_name = cp.add_utf8("<init>")?;
        let init_sig = cp.add_utf8("()V")?;
        let (inner_attr_idx, inner_entries) = prepare_inner_classes(&mut cp, inner_classes)?;

        let mut out = Vec::new();
        write_class_preamble(&mut out, &cp, this_class, super_class)?;
        out.extend_from_slice(&0u16.to_be_bytes()); // fields_count = 0
        out.extend_from_slice(&1u16.to_be_bytes()); // methods_count = 1 (<init>)
        write_default_init_method(
            &mut out,
            init_name,
            init_sig,
            code_attr_name,
            init_methodref,
        );
        write_class_attributes(&mut out, inner_attr_idx, &inner_entries)?;
        Ok(out)
    }

    pub fn emit_int_fields_class(
        internal_class_name: &str,
        fields: &[(String, u32)],
        inner_classes: &[InnerClassEntry<'_>],
    ) -> Result<Vec<u8>> {
        let field_count = u16::try_from(fields.len()).with_context(|| {
            format!(
                "JVM fields_count ({}) exceeds u16::MAX in {internal_class_name}",
                fields.len()
            )
        })?;

        let mut cp = ConstantPool::new();
        let this_class = cp.add_class(internal_class_name)?;
        let super_class = cp.add_class("java/lang/Object")?;
        let init_methodref = cp.add_methodref("java/lang/Object", "<init>", "()V")?;
        let code_attr_name = cp.add_utf8("Code")?;
        let init_name = cp.add_utf8("<init>")?;
        let init_sig = cp.add_utf8("()V")?;
        let int_sig = cp.add_utf8("I")?;
        let const_val_attr_name = cp.add_utf8("ConstantValue")?;
        let (inner_attr_idx, inner_entries) = prepare_inner_classes(&mut cp, inner_classes)?;

        let mut field_indices = Vec::with_capacity(fields.len());
        for (name, val) in fields {
            let name_idx = cp.add_utf8(name)?;
            let val_idx = cp.add_integer(*val as i32)?;
            field_indices.push((name_idx, val_idx));
        }

        let mut out = Vec::new();
        write_class_preamble(&mut out, &cp, this_class, super_class)?;
        out.extend_from_slice(&field_count.to_be_bytes());
        for (name_idx, val_idx) in field_indices {
            // JVM Spec §4.7.2: ConstantValue attributes are only applied by JVMs on `static final` fields.
            out.extend_from_slice(&0x0019u16.to_be_bytes()); // ACC_PUBLIC | ACC_STATIC | ACC_FINAL
            out.extend_from_slice(&name_idx.to_be_bytes());
            out.extend_from_slice(&int_sig.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&const_val_attr_name.to_be_bytes());
            out.extend_from_slice(&2u32.to_be_bytes());
            out.extend_from_slice(&val_idx.to_be_bytes());
        }

        out.extend_from_slice(&1u16.to_be_bytes()); // methods_count = 1 (<init>)
        write_default_init_method(
            &mut out,
            init_name,
            init_sig,
            code_attr_name,
            init_methodref,
        );
        write_class_attributes(&mut out, inner_attr_idx, &inner_entries)?;
        Ok(out)
    }

    pub fn emit_styleable_class(
        internal_class_name: &str,
        int_fields: &[(String, u32)],
        array_fields: &[(String, Vec<u32>)],
        inner_classes: &[InnerClassEntry<'_>],
    ) -> Result<Vec<u8>> {
        let total_fields =
            u16::try_from(int_fields.len() + array_fields.len()).with_context(|| {
                format!(
                    "JVM fields_count ({}) exceeds u16::MAX in {internal_class_name}",
                    int_fields.len() + array_fields.len()
                )
            })?;

        let mut cp = ConstantPool::new();
        let this_class = cp.add_class(internal_class_name)?;
        let super_class = cp.add_class("java/lang/Object")?;
        let init_methodref = cp.add_methodref("java/lang/Object", "<init>", "()V")?;
        let code_attr_name = cp.add_utf8("Code")?;
        let init_name = cp.add_utf8("<init>")?;
        let clinit_name = cp.add_utf8("<clinit>")?;
        let void_sig = cp.add_utf8("()V")?;
        let int_sig = cp.add_utf8("I")?;
        let array_sig = cp.add_utf8("[I")?;
        let const_val_attr_name = cp.add_utf8("ConstantValue")?;
        let (inner_attr_idx, inner_entries) = prepare_inner_classes(&mut cp, inner_classes)?;

        let mut int_field_indices = Vec::with_capacity(int_fields.len());
        for (name, val) in int_fields {
            let name_idx = cp.add_utf8(name)?;
            let val_idx = cp.add_integer(*val as i32)?;
            int_field_indices.push((name_idx, val_idx));
        }

        let mut array_field_indices = Vec::with_capacity(array_fields.len());
        for (name, vals) in array_fields {
            let name_idx = cp.add_utf8(name)?;
            let fieldref = cp.add_fieldref(internal_class_name, name, "[I")?;
            array_field_indices.push((name_idx, fieldref, vals.clone()));
        }

        // Partition array construction across private static helper methods (`initStyleables0()[[I`, ...)
        // when total elements are large so every method stays well below JVMS §4.7.3's 65,535-byte
        // `code_length` ceiling while `<clinit>` itself performs every `putstatic` on `static final`
        // fields (JVMS §4.9.2 / §6.5).
        const MAX_ELEMENTS_PER_HELPER: usize = 3_500;
        let total_elements: usize = array_field_indices.iter().map(|(_, _, v)| v.len()).sum();
        let use_helpers = total_elements > MAX_ELEMENTS_PER_HELPER;

        let mut helper_methods: Vec<(u16, u16, Vec<u8>)> = Vec::new(); // (name_idx, desc_idx, bytecode)
        let mut clinit_bytecode = Vec::new();

        if !array_fields.is_empty() {
            if !use_helpers {
                for (_, fieldref, vals) in &array_field_indices {
                    let arr_len = i32::try_from(vals.len())
                        .context("Styleable array length exceeds i32::MAX")?;
                    push_int(&mut clinit_bytecode, &mut cp, arr_len)?;
                    clinit_bytecode.push(0xBCu8); // newarray
                    clinit_bytecode.push(10u8); // T_INT
                    for (i, val) in vals.iter().enumerate() {
                        clinit_bytecode.push(0x59u8); // dup
                        push_int(&mut clinit_bytecode, &mut cp, i as i32)?;
                        push_int(&mut clinit_bytecode, &mut cp, *val as i32)?;
                        clinit_bytecode.push(0x4Fu8); // iastore
                    }
                    clinit_bytecode.push(0xB3u8); // putstatic
                    clinit_bytecode.extend_from_slice(&fieldref.to_be_bytes());
                }
                clinit_bytecode.push(0xB1u8); // return
            } else {
                let helper_desc = "()[[I";
                let helper_desc_idx = cp.add_utf8(helper_desc)?;
                let int_arr_class_idx = cp.add_class("[I")?;

                // Group arrays into chunks of <= MAX_ELEMENTS_PER_HELPER elements
                let mut batches: Vec<&[(u16, u16, Vec<u32>)]> = Vec::new();
                let mut start = 0usize;
                while start < array_field_indices.len() {
                    let mut end = start;
                    let mut count = 0usize;
                    while end < array_field_indices.len() {
                        let next_len = array_field_indices[end].2.len().max(1);
                        if end > start && count + next_len > MAX_ELEMENTS_PER_HELPER {
                            break;
                        }
                        count += next_len;
                        end += 1;
                    }
                    batches.push(&array_field_indices[start..end]);
                    start = end;
                }

                for (batch_idx, batch) in batches.iter().enumerate() {
                    let helper_name = format!("initStyleables{batch_idx}");
                    let helper_name_idx = cp.add_utf8(&helper_name)?;
                    let helper_methodref =
                        cp.add_methodref(internal_class_name, &helper_name, helper_desc)?;

                    let mut hcode = Vec::new();
                    push_int(&mut hcode, &mut cp, batch.len() as i32)?;
                    hcode.push(0xBDu8); // anewarray
                    hcode.extend_from_slice(&int_arr_class_idx.to_be_bytes());

                    for (slot, (_, _, vals)) in batch.iter().enumerate() {
                        hcode.push(0x59u8); // dup (int[][])
                        push_int(&mut hcode, &mut cp, slot as i32)?;
                        let arr_len = i32::try_from(vals.len())
                            .context("Styleable array length exceeds i32::MAX")?;
                        push_int(&mut hcode, &mut cp, arr_len)?;
                        hcode.push(0xBCu8); // newarray
                        hcode.push(10u8); // T_INT
                        for (i, val) in vals.iter().enumerate() {
                            hcode.push(0x59u8); // dup (int[])
                            push_int(&mut hcode, &mut cp, i as i32)?;
                            push_int(&mut hcode, &mut cp, *val as i32)?;
                            hcode.push(0x4Fu8); // iastore
                        }
                        hcode.push(0x53u8); // aastore (store int[] into int[][])
                    }
                    hcode.push(0xB0u8); // areturn

                    let hcode_len = u32::try_from(hcode.len())
                        .context("Styleable helper bytecode length overflow")?;
                    anyhow::ensure!(
                        hcode_len < 65536,
                        "JVM helper {helper_name} Code attribute length ({hcode_len}) exceeds 65535-byte limit in {internal_class_name}"
                    );
                    helper_methods.push((helper_name_idx, helper_desc_idx, hcode));

                    // In <clinit>: invoke helper and store each returned int[] into its static final field
                    clinit_bytecode.push(0xB8u8); // invokestatic
                    clinit_bytecode.extend_from_slice(&helper_methodref.to_be_bytes());
                    for (slot, (_, fieldref, _)) in batch.iter().enumerate() {
                        clinit_bytecode.push(0x59u8); // dup (int[][])
                        push_int(&mut clinit_bytecode, &mut cp, slot as i32)?;
                        clinit_bytecode.push(0x32u8); // aaload
                        clinit_bytecode.push(0xB3u8); // putstatic
                        clinit_bytecode.extend_from_slice(&fieldref.to_be_bytes());
                    }
                    clinit_bytecode.push(0x57u8); // pop (int[][])
                }
                clinit_bytecode.push(0xB1u8); // return
            }
        }

        let mut out = Vec::new();
        write_class_preamble(&mut out, &cp, this_class, super_class)?;
        out.extend_from_slice(&total_fields.to_be_bytes());

        for (name_idx, val_idx) in int_field_indices {
            out.extend_from_slice(&0x0019u16.to_be_bytes()); // ACC_PUBLIC | ACC_STATIC | ACC_FINAL
            out.extend_from_slice(&name_idx.to_be_bytes());
            out.extend_from_slice(&int_sig.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&const_val_attr_name.to_be_bytes());
            out.extend_from_slice(&2u32.to_be_bytes());
            out.extend_from_slice(&val_idx.to_be_bytes());
        }

        for (name_idx, _, _) in &array_field_indices {
            out.extend_from_slice(&0x0019u16.to_be_bytes()); // ACC_PUBLIC | ACC_STATIC | ACC_FINAL
            out.extend_from_slice(&name_idx.to_be_bytes());
            out.extend_from_slice(&array_sig.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        }

        let methods_count = if array_fields.is_empty() {
            1u16
        } else {
            u16::try_from(2 + helper_methods.len()).context("JVM methods_count exceeds u16::MAX")?
        };
        out.extend_from_slice(&methods_count.to_be_bytes());
        write_default_init_method(
            &mut out,
            init_name,
            void_sig,
            code_attr_name,
            init_methodref,
        );

        if !array_fields.is_empty() {
            let clinit_code_len = u32::try_from(clinit_bytecode.len())
                .context("JVM <clinit> bytecode length overflow")?;
            anyhow::ensure!(
                clinit_code_len < 65536,
                "JVM <clinit> Code attribute length ({clinit_code_len}) exceeds 65535-byte limit in {internal_class_name}"
            );

            out.extend_from_slice(&0x0008u16.to_be_bytes()); // ACC_STATIC
            out.extend_from_slice(&clinit_name.to_be_bytes());
            out.extend_from_slice(&void_sig.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());

            out.extend_from_slice(&code_attr_name.to_be_bytes());
            let clinit_attr_len = 2 + 2 + 4 + clinit_code_len + 2 + 2;
            out.extend_from_slice(&clinit_attr_len.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes()); // max_stack = 4
            out.extend_from_slice(&0u16.to_be_bytes()); // max_locals = 0
            out.extend_from_slice(&clinit_code_len.to_be_bytes());
            out.extend_from_slice(&clinit_bytecode);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());

            for (h_name_idx, h_desc_idx, hcode) in helper_methods {
                let h_len = hcode.len() as u32;
                out.extend_from_slice(&0x000Au16.to_be_bytes()); // ACC_PRIVATE | ACC_STATIC
                out.extend_from_slice(&h_name_idx.to_be_bytes());
                out.extend_from_slice(&h_desc_idx.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());

                out.extend_from_slice(&code_attr_name.to_be_bytes());
                let attr_len = 2 + 2 + 4 + h_len + 2 + 2;
                out.extend_from_slice(&attr_len.to_be_bytes());
                out.extend_from_slice(&7u16.to_be_bytes()); // max_stack = 7 (int[][], dup, slot, int[], dup, idx, val)
                out.extend_from_slice(&0u16.to_be_bytes()); // max_locals = 0
                out.extend_from_slice(&h_len.to_be_bytes());
                out.extend_from_slice(&hcode);
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&0u16.to_be_bytes());
            }
        }

        write_class_attributes(&mut out, inner_attr_idx, &inner_entries)?;
        Ok(out)
    }
}
