use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let lwip_root = manifest_dir.join("../../third_party/lwip/src");
    assert!(
        lwip_root.is_dir(),
        "missing vendored third_party/lwip/src at {}",
        lwip_root.display()
    );
    let csrc_dir = manifest_dir.join("csrc");

    let lwip_sources = [
        "core/def.c",
        "core/inet_chksum.c",
        "core/init.c",
        "core/ip.c",
        "core/mem.c",
        "core/memp.c",
        "core/netif.c",
        "core/pbuf.c",
        "core/stats.c",
        "core/sys.c",
        "core/tcp.c",
        "core/tcp_in.c",
        "core/tcp_out.c",
        "core/timeouts.c",
        "core/ipv4/icmp.c",
        "core/ipv4/ip4.c",
        "core/ipv4/ip4_addr.c",
        "core/ipv4/ip4_frag.c",
        "core/ipv6/icmp6.c",
        "core/ipv6/inet6.c",
        "core/ipv6/ip6.c",
        "core/ipv6/ip6_addr.c",
        "core/ipv6/ip6_frag.c",
        "core/ipv6/nd6.c",
    ];

    let mut build = cc::Build::new();
    build
        .include(&csrc_dir)
        .include(lwip_root.join("include"))
        .warnings(false);

    for rel in lwip_sources {
        let p = lwip_root.join(rel);
        println!("cargo:rerun-if-changed={}", p.display());
        build.file(p);
    }

    let shim_c = csrc_dir.join("lwip_shim.c");
    let shim_h = csrc_dir.join("lwip_shim.h");
    let opts_h = csrc_dir.join("lwipopts.h");
    let cc_h = csrc_dir.join("arch/cc.h");
    for f in [&shim_c, &shim_h, &opts_h, &cc_h] {
        println!("cargo:rerun-if-changed={}", f.display());
    }

    build.file(shim_c);
    build.compile("xb_lwip");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-lib=log");
    }
}
