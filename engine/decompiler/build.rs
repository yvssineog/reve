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

const SLEIGH_CPP_SOURCES: &[&str] = &[
    // Core
    "xml",
    "marshal",
    "space",
    "float",
    "address",
    "pcoderaw",
    "translate",
    "opcodes",
    "globalcontext",
    // Decompiler core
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
    "sleigh_arch",
    "inject_sleigh",
];

const WORKER_HEADERS: &[&str] = &["cpp/protocol.hh", "cpp/target.hh", "cpp/worker.hh"];

/// Written by `scripts/bootstrap.py` with the SHA-256 of the archive it installed.
const STAMP: &str = "archive.sha256";

fn main() {
    println!("cargo:rerun-if-changed=cpp/main.cc");
    for header in WORKER_HEADERS {
        println!("cargo:rerun-if-changed={header}");
    }
    println!("cargo:rerun-if-env-changed=REVE_SLEIGH_HOME");
    println!("cargo:rerun-if-env-changed=CXX");

    if cfg!(target_os = "windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let bootstrapped = manifest_dir
        .ancestors()
        .nth(2)
        .expect("the crate sits two levels below the repository root")
        .join(".tools/sleigh");
    let Some(sleigh_dir) = find_sleigh_dir(&bootstrapped) else {
        return skip(
            "SLEIGH sources not found: run `python3 scripts/bootstrap.py` or set REVE_SLEIGH_HOME",
            &bootstrapped,
        );
    };
    let cpp_dir = sleigh_dir.join("Ghidra/Features/Decompiler/src/decompile/cpp");
    if !cpp_dir.join("sleigh_arch.cc").is_file() {
        return skip(
            &format!(
                "{} has no sleigh_arch.cc: rerun `python3 scripts/bootstrap.py`",
                cpp_dir.display()
            ),
            &sleigh_dir,
        );
    }

    let cxx = env::var("CXX").unwrap_or_else(|_| "c++".to_owned());
    if Command::new(&cxx).arg("--version").output().is_err() {
        return skip(
            &format!("C++ compiler `{cxx}` not found: install one or set CXX"),
            &sleigh_dir,
        );
    }
    let stamp = sleigh_dir.join(STAMP);
    // Watching a missing file would rerun this script, and rebuild its dependents, on every build.
    if stamp.is_file() {
        println!("cargo:rerun-if-changed={}", stamp.display());
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj_dir = out_dir.join("objs");
    fs::create_dir_all(&obj_dir).expect("create OUT_DIR/objs");

    let mut jobs: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(SLEIGH_CPP_SOURCES.len() + 1);
    for &stem in SLEIGH_CPP_SOURCES {
        let src = cpp_dir.join(format!("{stem}.cc"));
        assert!(src.is_file(), "missing C++ source: {}", src.display());
        jobs.push((src, obj_dir.join(format!("{stem}.o"))));
    }
    let worker_src = manifest_dir.join("cpp/main.cc");
    let worker_obj = obj_dir.join("reve_worker.o");
    jobs.push((worker_src.clone(), worker_obj.clone()));

    let header_mtime = latest_mtime(&manifest_dir, WORKER_HEADERS);
    let objs: Vec<PathBuf> = jobs.iter().map(|(_, o)| o.clone()).collect();
    let stale: Vec<(PathBuf, PathBuf)> = jobs
        .into_iter()
        .filter(|(src, obj)| {
            let extra = (*src == worker_src).then_some(header_mtime).flatten();
            needs_rebuild(src, obj, extra)
        })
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
    println!("cargo:rustc-env=REVE_SLEIGH_HOME={}", sleigh_dir.display());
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

fn latest_mtime(root: &Path, paths: &[&str]) -> Option<SystemTime> {
    paths
        .iter()
        .filter_map(|rel| fs::metadata(root.join(rel)).ok()?.modified().ok())
        .max()
}

fn needs_rebuild(src: &Path, obj: &Path, extra_dep: Option<SystemTime>) -> bool {
    let Ok(obj_meta) = fs::metadata(obj) else {
        return true;
    };
    let Ok(src_meta) = fs::metadata(src) else {
        return true;
    };
    let obj_time = obj_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let src_time = src_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    src_time > obj_time || extra_dep.is_some_and(|t| t > obj_time)
}

/// Watches the stamp even while it is missing, so the first build after bootstrap tries again.
fn skip(why: &str, sleigh_dir: &Path) {
    println!(
        "cargo:rerun-if-changed={}",
        sleigh_dir.join(STAMP).display()
    );
    println!("cargo:warning={why}; the decompiler worker is not built");
}

fn find_sleigh_dir(bootstrapped: &Path) -> Option<PathBuf> {
    let candidates = [
        env::var_os("REVE_SLEIGH_HOME").map(PathBuf::from),
        Some(bootstrapped.to_path_buf()),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|dir| has_cpp_sources(dir))
}

fn has_cpp_sources(dir: &Path) -> bool {
    dir.join("Ghidra/Features/Decompiler/src/decompile/cpp")
        .is_dir()
}
