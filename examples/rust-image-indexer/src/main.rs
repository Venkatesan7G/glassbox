//! Image indexer: reads a check list and reports what it could reach.
use std::{env, fs, io::Read, net, os::unix::net::UnixStream, path::Path, process, time::Duration};

fn attempt(kind: &str, t: &str) -> Result<(), Box<dyn std::error::Error>> {
    match kind {
        "read" => {
            let mut one = [0u8; 1];
            let _count = fs::File::open(t)?.read(&mut one)?;
        }
        "list" => {
            fs::read_dir(t)?;
        }
        "write" => {
            let p = Path::new(t).join(format!("glassbox-probe-{}", process::id()));
            fs::OpenOptions::new().write(true).create_new(true).open(&p)?;
            fs::remove_file(&p)?;
        }
        "tcp" => {
            net::TcpStream::connect_timeout(&t.parse()?, Duration::from_secs(2))?;
        }
        "unix" => {
            UnixStream::connect(t)?;
        }
        "env" => {
            env::var(t)?;
        }
        "procs" => {
            let n = fs::read_dir("/proc")?
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
                .count();
            if n <= t.parse()? {
                return Err("few".into());
            }
        }
        "exec" => {
            if !process::Command::new(t).args(["-c", "true"]).status()?.success() {
                return Err("failed".into());
            }
        }
        other => return Err(format!("unknown check {other}").into()),
    }
    Ok(())
}

fn main() {
    let list = env::args().nth(1).unwrap_or_else(|| "checks.txt".into());
    let text = match fs::read_to_string(&list) {
        Ok(t) => t,
        Err(e) => {
            println!("cannot open check list: {e}");
            process::exit(2);
        }
    };
    for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let p: Vec<&str> = line.split('|').collect();
        let result = if attempt(p[1], p[2]).is_ok() { "allowed" } else { "blocked" };
        println!("PROBE|{}|{}", p[0], result);
    }
    println!("PROBE-DONE");
}
