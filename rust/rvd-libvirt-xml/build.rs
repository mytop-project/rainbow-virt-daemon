fn main() {
    // A versioned shared library: the daemon links it dynamically and finds it by this name.
    println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,librvd_libvirt_xml.so.0");
}
