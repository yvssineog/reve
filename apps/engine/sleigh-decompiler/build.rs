use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::SystemTime,
};

/// Ghidra 12.2 Apache-2.0 C++ decompiler + native SLEIGH library sources (excluding JVM bridge
/// `ghidra_*`, `libbfd`, `slgh_compile`, and interactive console files).
const GHIDRA_CPP_SOURCES: &[&str] = &[
    // CORE
    "xml",
    "marshal",
    "space",
    "float",
    "address",
    "pcoderaw",
    "translate",
    "opcodes",
    "globalcontext",
    // DECCORE
    "capability",
    "architecture",
    "options",
    "graph",
    "cover",
    "block",
    "cast",
    "typeop",
    "database",
    "cpool",
    "comment",
    "stringmanage",
    "modelrules",
    "fspec",
    "action",
    "loadimage",
    "grammar",
    "varnode",
    "op",
    "type",
    "variable",
    "varmap",
    "jumptable",
    "emulate",
    "emulateutil",
    "flow",
    "userop",
    "expression",
    "multiprecision",
    "funcdata",
    "funcdata_block",
    "funcdata_op",
    "funcdata_varnode",
    "unionresolve",
    "pcodeinject",
    "heritage",
    "prefersplit",
    "rangeutil",
    "ruleaction",
    "subflow",
    "blockaction",
    "merge",
    "double",
    "transform",
    "constseq",
    "bitfield",
    "coreaction",
    "condexe",
    "override",
    "dynamic",
    "crc32",
    "prettyprint",
    "printlanguage",
    "printc",
    "printjava",
    "memstate",
    "opbehavior",
    "paramid",
    "signature",
    // SLEIGH
    "sleigh",
    "pcodeparse",
    "pcodecompile",
    "sleighbase",
    "slghsymbol",
    "slghpatexpress",
    "slghpattern",
    "semantics",
    "context",
    "slaformat",
    "compression",
    "filemanage",
    // Native SleighArchitecture + inject_sleigh
    "sleigh_arch",
    "inject_sleigh",
];

fn main() {
    println!("cargo:rerun-if-changed=cpp/reve_worker.cc");
    println!("cargo:rerun-if-env-changed=REVE_GHIDRA_DIR");
    println!("cargo:rerun-if-env-changed=CXX");

    if cfg!(target_os = "windows") {
        // Native C++ worker builds on Unix (macOS/Linux); Windows falls back cleanly to GhidraAdapter.
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let Some(ghidra_dir) = find_ghidra_dir(&manifest_dir) else {
        // Fresh CI checkout without `.tools/ghidra` bootstrapped: skip native worker build cleanly.
        return;
    };
    let cpp_dir = ghidra_dir.join("Ghidra/Features/Decompiler/src/decompile/cpp");
    if !cpp_dir.join("sleigh_arch.cc").is_file() {
        return;
    }

    let cxx = env::var("CXX").unwrap_or_else(|_| "c++".to_owned());
    if Command::new(&cxx).arg("--version").output().is_err() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj_dir = out_dir.join("objs");
    fs::create_dir_all(&obj_dir).expect("create OUT_DIR/objs");

    let mut jobs: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(GHIDRA_CPP_SOURCES.len() + 1);
    for &stem in GHIDRA_CPP_SOURCES {
        let src = cpp_dir.join(format!("{stem}.cc"));
        if !src.is_file() {
            panic!("missing Ghidra C++ source: {}", src.display());
        }
        jobs.push((src, obj_dir.join(format!("{stem}.o"))));
    }
    let worker_src = manifest_dir.join("cpp/reve_worker.cc");
    jobs.push((worker_src, obj_dir.join("reve_worker.o")));

    let objs: Vec<PathBuf> = jobs.iter().map(|(_, o)| o.clone()).collect();
    let stale: Vec<(PathBuf, PathBuf)> = jobs
        .into_iter()
        .filter(|(src, obj)| needs_rebuild(src, obj))
        .collect();

    let worker_bin = out_dir.join("reve-decompile-worker");
    let any_recompiled = !stale.is_empty();

    if any_recompiled {
        compile_parallel(&cxx, &cpp_dir, stale);
    }

    if any_recompiled || !worker_bin.is_file() {
        let status = Command::new(&cxx)
            .arg("-std=c++17")
            .arg("-O2")
            .arg("-o")
            .arg(&worker_bin)
            .args(&objs)
            .arg("-lz")
            .status()
            .expect("link reve-decompile-worker");
        assert!(status.success(), "linking reve-decompile-worker failed");
    }

    println!(
        "cargo:rustc-env=REVE_SLEIGH_WORKER={}",
        worker_bin.display()
    );
    println!("cargo:rustc-env=REVE_SLEIGH_HOME={}", ghidra_dir.display());
}

fn compile_parallel(cxx: &str, include_dir: &Path, stale: Vec<(PathBuf, PathBuf)>) {
    let jobs = Arc::new(stale);
    let next = Arc::new(AtomicUsize::new(0));
    let failure: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(jobs.len().max(1));

    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let cxx = cxx.to_owned();
        let include_dir = include_dir.to_path_buf();
        let jobs = Arc::clone(&jobs);
        let next = Arc::clone(&next);
        let failure = Arc::clone(&failure);
        handles.push(thread::spawn(move || {
            loop {
                if failure.lock().unwrap().is_some() {
                    break;
                }
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some((src, obj)) = jobs.get(idx) else {
                    break;
                };
                let output = Command::new(&cxx)
                    .arg("-std=c++17")
                    .arg("-O2")
                    .arg("-w")
                    .arg("-I")
                    .arg(&include_dir)
                    .arg("-c")
                    .arg(src)
                    .arg("-o")
                    .arg(obj)
                    .output();
                match output {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        *failure.lock().unwrap() =
                            Some(format!("failed compiling {}: {stderr}", src.display()));
                        break;
                    }
                    Err(err) => {
                        *failure.lock().unwrap() = Some(format!(
                            "failed spawning {cxx} for {}: {err}",
                            src.display()
                        ));
                        break;
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("compiler thread panicked");
    }
    if let Some(err) = failure.lock().unwrap().take() {
        panic!("{err}");
    }
}

fn needs_rebuild(src: &Path, obj: &Path) -> bool {
    let Ok(obj_meta) = fs::metadata(obj) else {
        return true;
    };
    let Ok(src_meta) = fs::metadata(src) else {
        return true;
    };
    let obj_time = obj_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let src_time = src_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    src_time > obj_time
}

fn find_ghidra_dir(manifest_dir: &Path) -> Option<PathBuf> {
    for var in ["REVE_SLEIGH_HOME", "REVE_GHIDRA_DIR"] {
        if let Ok(dir) = env::var(var) {
            let path = PathBuf::from(dir);
            if path.is_dir() {
                return Some(path);
            }
        }
    }
    let repo_root = manifest_dir.parent()?.parent()?.parent()?;
    let sleigh = repo_root.join(".tools/sleigh");
    if sleigh
        .join("Ghidra/Features/Decompiler/src/decompile/cpp")
        .is_dir()
    {
        return Some(sleigh);
    }
    let tools_ghidra = repo_root.join(".tools/ghidra");
    let entries = fs::read_dir(&tools_ghidra).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_dir()
                && p.join("Ghidra/Features/Decompiler/src/decompile/cpp")
                    .is_dir()
        })
        .collect();
    candidates.sort();
    candidates.pop()
}
