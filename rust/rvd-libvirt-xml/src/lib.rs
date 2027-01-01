//! Reads libvirt domain XML into rainbow-virtd's typed device tree (tracker #1037, J5; D-MAP3: parsing libvirt XML we
//! did not write is Rust). The C daemon calls it through two functions and gets JSON back; nothing here writes XML.
//!
//! The tree names every device libvirt defines. The kinds the Environment Manager edits (disks, network interfaces,
//! graphics, video, sound, input, filesystems, host devices, serial ports, channels, consoles, controllers, TPM, RNG,
//! watchdog, panic, smartcard, vsock, memory balloon) get their fields by name; anything else is kept as its element name
//! and attributes, so nothing in a definition is hidden.

use roxmltree::{Document, Node, ParsingOptions};
use std::ffi::{c_char, CStr, CString};
use std::fmt::Write;

/// At most this much XML is read: a domain definition is a few kilobytes.
const MAX_XML: usize = 4 * 1024 * 1024;

struct Json(String);

impl Json {
    fn new() -> Self {
        Json(String::new())
    }
    fn raw(&mut self, s: &str) {
        self.0.push_str(s);
    }
    fn string(&mut self, s: &str) {
        self.0.push('"');
        for c in s.chars() {
            match c {
                '"' => self.0.push_str("\\\""),
                '\\' => self.0.push_str("\\\\"),
                '\n' => self.0.push_str("\\n"),
                '\r' => self.0.push_str("\\r"),
                '\t' => self.0.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.0, "\\u{:04x}", c as u32);
                }
                c => self.0.push(c),
            }
        }
        self.0.push('"');
    }
    fn opt(&mut self, s: Option<&str>) {
        match s {
            Some(s) => self.string(s),
            None => self.raw("null"),
        }
    }
    fn num(&mut self, n: Option<u64>) {
        match n {
            Some(n) => {
                let _ = write!(self.0, "{}", n);
            }
            None => self.raw("null"),
        }
    }
}

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|n| n.is_element() && n.tag_name().name() == name)
}

fn children<'a, 'i>(node: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    node.children().filter(move |n| n.is_element() && n.tag_name().name() == name)
}

fn text<'a>(node: Option<Node<'a, '_>>) -> Option<&'a str> {
    node.and_then(|n| n.text()).map(str::trim).filter(|t| !t.is_empty())
}

fn attr<'a>(node: Option<Node<'a, '_>>, name: &str) -> Option<&'a str> {
    node.and_then(|n| n.attribute(name))
}

/// A libvirt memory amount in bytes, from its value and `unit` (KiB when none).
fn bytes(node: Option<Node<'_, '_>>) -> Option<u64> {
    let node = node?;
    let value: u64 = node.text()?.trim().parse().ok()?;
    let scale: u64 = match node.attribute("unit").unwrap_or("KiB") {
        "b" | "bytes" => 1,
        "KB" => 1000,
        "k" | "KiB" => 1024,
        "MB" => 1_000_000,
        "M" | "MiB" => 1 << 20,
        "GB" => 1_000_000_000,
        "G" | "GiB" => 1 << 30,
        "TB" => 1_000_000_000_000,
        "T" | "TiB" => 1 << 40,
        _ => return None,
    };
    value.checked_mul(scale)
}

fn number(s: Option<&str>) -> Option<u64> {
    s.and_then(|s| s.trim().parse().ok())
}

/// Every attribute of an element, as a JSON object.
fn attributes(out: &mut Json, node: Node) {
    out.raw("{");
    for (i, a) in node.attributes().enumerate() {
        if i > 0 {
            out.raw(",");
        }
        out.string(a.name());
        out.raw(":");
        out.string(a.value());
    }
    out.raw("}");
}

/// An element the tree has no named fields for: its name, attributes and child elements, recursively.
fn generic(out: &mut Json, node: Node, depth: usize) {
    out.raw("{\"element\":");
    out.string(node.tag_name().name());
    out.raw(",\"attributes\":");
    attributes(out, node);
    out.raw(",\"text\":");
    out.opt(if node.children().any(|c| c.is_element()) { None } else { text(Some(node)) });
    out.raw(",\"children\":[");
    if depth < 8 {
        for (i, c) in node.children().filter(|c| c.is_element()).enumerate() {
            if i > 0 {
                out.raw(",");
            }
            generic(out, c, depth + 1);
        }
    }
    out.raw("]}");
}

fn field(out: &mut Json, first: &mut bool, name: &str) {
    if !*first {
        out.raw(",");
    }
    *first = false;
    out.string(name);
    out.raw(":");
}

fn address(out: &mut Json, first: &mut bool, device: Node) {
    field(out, first, "address");
    match child(device, "address") {
        Some(a) => attributes(out, a),
        None => out.raw("null"),
    }
}

fn disk(out: &mut Json, d: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "device");
    out.opt(Some(d.attribute("device").unwrap_or("disk")));
    field(out, &mut f, "type");
    out.opt(d.attribute("type"));
    let source = child(d, "source");
    field(out, &mut f, "source");
    match source {
        Some(s) => {
            out.raw("{\"file\":");
            out.opt(s.attribute("file"));
            out.raw(",\"dev\":");
            out.opt(s.attribute("dev"));
            out.raw(",\"dir\":");
            out.opt(s.attribute("dir"));
            out.raw(",\"pool\":");
            out.opt(s.attribute("pool"));
            out.raw(",\"volume\":");
            out.opt(s.attribute("volume"));
            out.raw(",\"protocol\":");
            out.opt(s.attribute("protocol"));
            out.raw(",\"name\":");
            out.opt(s.attribute("name"));
            out.raw("}");
        }
        None => out.raw("null"),
    }
    let target = child(d, "target");
    field(out, &mut f, "target");
    out.opt(attr(target, "dev"));
    field(out, &mut f, "bus");
    out.opt(attr(target, "bus"));
    let driver = child(d, "driver");
    field(out, &mut f, "format");
    out.opt(attr(driver, "type"));
    field(out, &mut f, "cache");
    out.opt(attr(driver, "cache"));
    field(out, &mut f, "discard");
    out.opt(attr(driver, "discard"));
    field(out, &mut f, "readOnly");
    out.raw(if child(d, "readonly").is_some() { "true" } else { "false" });
    field(out, &mut f, "shareable");
    out.raw(if child(d, "shareable").is_some() { "true" } else { "false" });
    field(out, &mut f, "serial");
    out.opt(text(child(d, "serial")));
    field(out, &mut f, "bootOrder");
    out.num(number(attr(child(d, "boot"), "order")));
    address(out, &mut f, d);
    out.raw("}");
}

fn interface(out: &mut Json, n: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "type");
    out.opt(n.attribute("type"));
    let source = child(n, "source");
    field(out, &mut f, "source");
    out.opt(attr(source, "network").or(attr(source, "bridge")).or(attr(source, "dev")));
    field(out, &mut f, "sourceMode");
    out.opt(attr(source, "mode"));
    field(out, &mut f, "portgroup");
    out.opt(attr(source, "portgroup"));
    field(out, &mut f, "model");
    out.opt(attr(child(n, "model"), "type"));
    field(out, &mut f, "mac");
    out.opt(attr(child(n, "mac"), "address"));
    field(out, &mut f, "linkState");
    out.opt(attr(child(n, "link"), "state"));
    field(out, &mut f, "target");
    out.opt(attr(child(n, "target"), "dev"));
    field(out, &mut f, "bootOrder");
    out.num(number(attr(child(n, "boot"), "order")));
    address(out, &mut f, n);
    out.raw("}");
}

fn graphics(out: &mut Json, g: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "type");
    out.opt(g.attribute("type"));
    field(out, &mut f, "port");
    out.opt(g.attribute("port"));
    field(out, &mut f, "autoport");
    out.opt(g.attribute("autoport"));
    let listen = child(g, "listen");
    field(out, &mut f, "listenType");
    out.opt(attr(listen, "type"));
    field(out, &mut f, "listen");
    out.opt(attr(listen, "address").or(attr(listen, "socket")).or(g.attribute("listen")));
    field(out, &mut f, "gl");
    out.opt(attr(child(g, "gl"), "enable"));
    field(out, &mut f, "rendernode");
    out.opt(attr(child(g, "gl"), "rendernode"));
    out.raw("}");
}

fn filesystem(out: &mut Json, n: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "type");
    out.opt(n.attribute("type"));
    field(out, &mut f, "accessMode");
    out.opt(n.attribute("accessmode"));
    field(out, &mut f, "driver");
    out.opt(attr(child(n, "driver"), "type"));
    field(out, &mut f, "source");
    let source = child(n, "source");
    out.opt(attr(source, "dir").or(attr(source, "file")).or(attr(source, "name")).or(attr(source, "socket")));
    field(out, &mut f, "target");
    out.opt(attr(child(n, "target"), "dir"));
    field(out, &mut f, "readOnly");
    out.raw(if child(n, "readonly").is_some() { "true" } else { "false" });
    out.raw("}");
}

/// A device with a type attribute and a model: video, sound, input, controller, watchdog, panic, RNG, TPM, smartcard,
/// vsock, memory balloon. Its type, model and every attribute of the element, plus its address.
fn modelled(out: &mut Json, n: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "type");
    out.opt(n.attribute("type"));
    field(out, &mut f, "model");
    out.opt(n.attribute("model").or(attr(child(n, "model"), "type")).or(attr(child(n, "model"), "name")));
    field(out, &mut f, "attributes");
    attributes(out, n);
    field(out, &mut f, "detail");
    generic(out, n, 0);
    address(out, &mut f, n);
    out.raw("}");
}

fn char_device(out: &mut Json, n: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "type");
    out.opt(n.attribute("type"));
    let target = child(n, "target");
    field(out, &mut f, "targetType");
    out.opt(attr(target, "type"));
    field(out, &mut f, "targetName");
    out.opt(attr(target, "name"));
    field(out, &mut f, "targetPort");
    out.opt(attr(target, "port"));
    field(out, &mut f, "source");
    out.opt(attr(child(n, "source"), "path").or(attr(child(n, "source"), "mode")));
    out.raw("}");
}

fn hostdev(out: &mut Json, n: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "mode");
    out.opt(n.attribute("mode"));
    field(out, &mut f, "type");
    out.opt(n.attribute("type"));
    field(out, &mut f, "managed");
    out.opt(n.attribute("managed"));
    let source = child(n, "source");
    field(out, &mut f, "vendor");
    out.opt(attr(source.and_then(|s| child(s, "vendor")), "id"));
    field(out, &mut f, "product");
    out.opt(attr(source.and_then(|s| child(s, "product")), "id"));
    field(out, &mut f, "sourceAddress");
    match source.and_then(|s| child(s, "address")) {
        Some(a) => attributes(out, a),
        None => out.raw("null"),
    }
    field(out, &mut f, "startupPolicy");
    out.opt(attr(source, "startupPolicy"));
    address(out, &mut f, n);
    out.raw("}");
}

const NAMED: &[&str] = &[
    "disk", "interface", "graphics", "filesystem", "hostdev", "serial", "console", "channel", "parallel", "video",
    "sound", "input", "controller", "watchdog", "panic", "rng", "tpm", "smartcard", "vsock", "memballoon", "emulator",
];

fn list(out: &mut Json, first: &mut bool, key: &str, devices: Node, element: &'static str, render: fn(&mut Json, Node)) {
    field(out, first, key);
    out.raw("[");
    for (i, d) in children(devices, element).enumerate() {
        if i > 0 {
            out.raw(",");
        }
        render(out, d);
    }
    out.raw("]");
}

fn domain(out: &mut Json, root: Node) {
    let mut f = true;
    out.raw("{");
    field(out, &mut f, "type");
    out.opt(root.attribute("type"));
    field(out, &mut f, "name");
    out.opt(text(child(root, "name")));
    field(out, &mut f, "uuid");
    out.opt(text(child(root, "uuid")));
    field(out, &mut f, "title");
    out.opt(text(child(root, "title")));
    field(out, &mut f, "description");
    out.opt(text(child(root, "description")));

    field(out, &mut f, "memory");
    out.raw("{\"bytes\":");
    out.num(bytes(child(root, "currentMemory")).or(bytes(child(root, "memory"))));
    out.raw(",\"maxBytes\":");
    out.num(bytes(child(root, "memory")));
    out.raw(",\"shared\":");
    let shared = child(root, "memoryBacking")
        .map(|m| attr(child(m, "access"), "mode") == Some("shared") || child(m, "source").map(|s| s.attribute("type")) == Some(Some("memfd")))
        .unwrap_or(false);
    out.raw(if shared { "true" } else { "false" });
    out.raw(",\"hugepages\":");
    out.raw(if child(root, "memoryBacking").and_then(|m| child(m, "hugepages")).is_some() { "true" } else { "false" });
    out.raw("}");

    let vcpu = child(root, "vcpu");
    field(out, &mut f, "vcpus");
    out.raw("{\"max\":");
    out.num(number(text(vcpu)));
    out.raw(",\"current\":");
    out.num(number(attr(vcpu, "current")).or(number(text(vcpu))));
    out.raw(",\"placement\":");
    out.opt(attr(vcpu, "placement"));
    out.raw("}");

    let cpu = child(root, "cpu");
    field(out, &mut f, "cpu");
    out.raw("{\"mode\":");
    out.opt(attr(cpu, "mode"));
    out.raw(",\"model\":");
    out.opt(text(cpu.and_then(|c| child(c, "model"))));
    let topology = cpu.and_then(|c| child(c, "topology"));
    out.raw(",\"topology\":");
    match topology {
        Some(t) => attributes(out, t),
        None => out.raw("null"),
    }
    out.raw(",\"features\":[");
    if let Some(c) = cpu {
        for (i, feature) in children(c, "feature").enumerate() {
            if i > 0 {
                out.raw(",");
            }
            attributes(out, feature);
        }
    }
    out.raw("]}");

    let os = child(root, "os");
    let os_type = os.and_then(|o| child(o, "type"));
    field(out, &mut f, "os");
    out.raw("{\"type\":");
    out.opt(text(os_type));
    out.raw(",\"arch\":");
    out.opt(attr(os_type, "arch"));
    out.raw(",\"machine\":");
    out.opt(attr(os_type, "machine"));
    out.raw(",\"firmware\":");
    out.opt(attr(os, "firmware"));
    out.raw(",\"loader\":");
    out.opt(text(os.and_then(|o| child(o, "loader"))));
    out.raw(",\"secureBoot\":");
    out.opt(attr(os.and_then(|o| child(o, "loader")), "secure"));
    out.raw(",\"boot\":[");
    if let Some(o) = os {
        for (i, b) in children(o, "boot").enumerate() {
            if i > 0 {
                out.raw(",");
            }
            out.opt(b.attribute("dev"));
        }
    }
    out.raw("],\"bootMenu\":");
    out.opt(attr(os.and_then(|o| child(o, "bootmenu")), "enable"));
    out.raw(",\"kernel\":");
    out.opt(text(os.and_then(|o| child(o, "kernel"))));
    out.raw(",\"initrd\":");
    out.opt(text(os.and_then(|o| child(o, "initrd"))));
    out.raw(",\"cmdline\":");
    out.opt(text(os.and_then(|o| child(o, "cmdline"))));
    out.raw("}");

    field(out, &mut f, "features");
    out.raw("[");
    if let Some(features) = child(root, "features") {
        for (i, feature) in features.children().filter(|c| c.is_element()).enumerate() {
            if i > 0 {
                out.raw(",");
            }
            out.string(feature.tag_name().name());
        }
    }
    out.raw("]");

    field(out, &mut f, "devices");
    out.raw("{");
    let mut d = true;
    match child(root, "devices") {
        Some(devices) => {
            field(out, &mut d, "emulator");
            out.opt(text(child(devices, "emulator")));
            list(out, &mut d, "disks", devices, "disk", disk);
            list(out, &mut d, "interfaces", devices, "interface", interface);
            list(out, &mut d, "graphics", devices, "graphics", graphics);
            list(out, &mut d, "filesystems", devices, "filesystem", filesystem);
            list(out, &mut d, "hostdevs", devices, "hostdev", hostdev);
            list(out, &mut d, "serials", devices, "serial", char_device);
            list(out, &mut d, "consoles", devices, "console", char_device);
            list(out, &mut d, "channels", devices, "channel", char_device);
            list(out, &mut d, "parallels", devices, "parallel", char_device);
            list(out, &mut d, "video", devices, "video", |o, n| modelled(o, child(n, "model").unwrap_or(n)));
            list(out, &mut d, "sound", devices, "sound", modelled);
            list(out, &mut d, "inputs", devices, "input", modelled);
            list(out, &mut d, "controllers", devices, "controller", modelled);
            list(out, &mut d, "watchdogs", devices, "watchdog", modelled);
            list(out, &mut d, "panics", devices, "panic", modelled);
            list(out, &mut d, "rngs", devices, "rng", modelled);
            list(out, &mut d, "tpms", devices, "tpm", modelled);
            list(out, &mut d, "smartcards", devices, "smartcard", modelled);
            list(out, &mut d, "vsocks", devices, "vsock", modelled);
            list(out, &mut d, "memballoons", devices, "memballoon", modelled);
            field(out, &mut d, "other");
            out.raw("[");
            let mut first = true;
            for other in devices.children().filter(|c| c.is_element() && !NAMED.contains(&c.tag_name().name())) {
                if !first {
                    out.raw(",");
                }
                first = false;
                generic(out, other, 0);
            }
            out.raw("]");
        }
        None => {}
    }
    out.raw("}}");
}

fn parse(xml: &str) -> Result<String, &'static str> {
    if xml.len() > MAX_XML {
        return Err("The definition is too large.");
    }
    let options = ParsingOptions { allow_dtd: false, ..ParsingOptions::default() };
    let doc = Document::parse_with_options(xml, options).map_err(|_| "The definition is not well-formed XML.")?;
    let root = doc.root_element();
    if root.tag_name().name() != "domain" {
        return Err("The definition is not a libvirt domain.");
    }
    let mut out = Json::new();
    domain(&mut out, root);
    Ok(out.0)
}

/// The source files of a domain's file-backed disks (device `disk`, type `file`), in order: what `vm-delete` may delete.
fn disk_files(xml: &str) -> Result<String, &'static str> {
    if xml.len() > MAX_XML {
        return Err("The definition is too large.");
    }
    let options = ParsingOptions { allow_dtd: false, ..ParsingOptions::default() };
    let doc = Document::parse_with_options(xml, options).map_err(|_| "The definition is not well-formed XML.")?;
    let root = doc.root_element();
    let mut out = Json::new();
    out.raw("[");
    let mut first = true;
    if root.tag_name().name() == "domain" {
        if let Some(devices) = child(root, "devices") {
            for d in children(devices, "disk") {
                // Both attributes written out, as vm-delete always required: nothing is deleted on a default.
                if d.attribute("device") != Some("disk") || d.attribute("type") != Some("file") {
                    continue;
                }
                if let Some(file) = attr(child(d, "source"), "file").filter(|f| !f.is_empty()) {
                    if !first {
                        out.raw(",");
                    }
                    first = false;
                    out.string(file);
                }
            }
        }
    }
    out.raw("]");
    Ok(out.0)
}

fn call(xml: *const c_char, f: fn(&str) -> Result<String, &'static str>) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        if xml.is_null() {
            return Err("No definition was given.");
        }
        // SAFETY: the caller passes a NUL-terminated string that outlives this call.
        let text = unsafe { CStr::from_ptr(xml) }.to_str().map_err(|_| "The definition is not UTF-8.")?;
        f(text)
    });
    let json = match result {
        Ok(Ok(json)) => json,
        Ok(Err(reason)) => {
            let mut out = Json::new();
            out.raw("{\"error\":");
            out.string(reason);
            out.raw("}");
            out.0
        }
        Err(_) => "{\"error\":\"The definition could not be read.\"}".to_string(),
    };
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// The typed device tree of a domain definition as JSON, or `{"error":...}`. Free the result with `rvd_xml_free`.
#[no_mangle]
pub extern "C" fn rvd_xml_domain_tree(xml: *const c_char) -> *mut c_char {
    call(xml, parse)
}

/// The file-backed disk sources of a domain definition as a JSON array, or `{"error":...}`. Free with `rvd_xml_free`.
#[no_mangle]
pub extern "C" fn rvd_xml_domain_disk_files(xml: *const c_char) -> *mut c_char {
    call(xml, disk_files)
}

/// Frees a string this library returned.
#[no_mangle]
pub extern "C" fn rvd_xml_free(text: *mut c_char) {
    if !text.is_null() {
        // SAFETY: `text` came from CString::into_raw in this library and is freed once.
        drop(unsafe { CString::from_raw(text) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &str = r#"<domain type='kvm'>
  <name>demo</name><uuid>5a1c0b5e-0000-4000-8000-000000000001</uuid>
  <memory unit='GiB'>4</memory><currentMemory unit='MiB'>2048</currentMemory>
  <memoryBacking><source type='memfd'/><access mode='shared'/></memoryBacking>
  <vcpu placement='static' current='2'>4</vcpu>
  <os firmware='efi'><type arch='x86_64' machine='q35'>hvm</type><boot dev='hd'/><boot dev='cdrom'/></os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough'><topology sockets='1' dies='1' cores='2' threads='2'/></cpu>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2' discard='unmap'/><source file='/home/u/a.qcow2'/><target dev='vda' bus='virtio'/></disk>
    <disk type='file' device='cdrom'><source file='/home/u/install.iso'/><target dev='sda' bus='sata'/><readonly/></disk>
    <interface type='network'><mac address='52:54:00:12:34:56'/><source network='default'/><model type='virtio'/></interface>
    <graphics type='spice' autoport='yes'><listen type='none'/><gl enable='yes' rendernode='/dev/dri/renderD128'/></graphics>
    <video><model type='virtio' heads='1'/></video>
    <filesystem type='mount' accessmode='passthrough'><driver type='virtiofs'/><source dir='/home/u/share'/><target dir='share'/></filesystem>
    <tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>
    <iommu model='intel'/>
  </devices>
</domain>"#;

    #[test]
    fn reads_the_tree() {
        let json = parse(DOMAIN).unwrap();
        for wanted in [
            r#""memory":{"bytes":2147483648,"maxBytes":4294967296,"shared":true,"hugepages":false}"#,
            r#""vcpus":{"max":4,"current":2,"placement":"static"}"#,
            r#""boot":["hd","cdrom"]"#,
            r#""features":["acpi","apic"]"#,
            r#""file":"/home/u/a.qcow2""#,
            r#""format":"qcow2""#,
            r#""readOnly":true"#,
            r#""mac":"52:54:00:12:34:56""#,
            r#""source":"default""#,
            r#""rendernode":"/dev/dri/renderD128""#,
            r#""driver":"virtiofs""#,
            r#""model":"tpm-crb""#,
            r#""element":"iommu""#,
        ] {
            assert!(json.contains(wanted), "missing {wanted} in {json}");
        }
    }

    #[test]
    fn lists_only_file_disks() {
        assert_eq!(disk_files(DOMAIN).unwrap(), r#"["/home/u/a.qcow2"]"#);
    }

    #[test]
    fn refuses_what_is_not_a_domain() {
        assert!(parse("<network/>").is_err());
        assert!(parse("<domain>").is_err());
        assert!(parse("<!DOCTYPE d [<!ENTITY x 'y'>]><domain/>").is_err());
    }

    #[test]
    fn escapes_text() {
        let json = parse("<domain><name>a\"b\\c\n</name></domain>").unwrap();
        assert!(json.contains(r#""name":"a\"b\\c""#), "{json}");
    }

    #[test]
    fn ffi_round_trip() {
        let xml = CString::new(DOMAIN).unwrap();
        let out = rvd_xml_domain_disk_files(xml.as_ptr());
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        rvd_xml_free(out);
        assert_eq!(text, r#"["/home/u/a.qcow2"]"#);
        let out = rvd_xml_domain_tree(std::ptr::null());
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        rvd_xml_free(out);
        assert!(text.starts_with("{\"error\""));
    }
}
