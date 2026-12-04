// Сброс root после открытия сокета.
//
// Root нужен только чтобы получить AF_PACKET сокет / BPF дескриптор. Открытый fd
// продолжает работать и без прав, так что весь разбор чужих пакетов идёт уже
// непривилегированным.

use std::ffi::CStr;

use anyhow::{Result, bail};

// под кем в итоге работаем, если что-то поменялось
pub struct Dropped {
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
}

pub fn is_root() -> bool {
    // SAFETY: обычный сисколл без аргументов
    unsafe { libc::geteuid() == 0 }
}

pub fn drop_root() -> Result<Option<Dropped>> {
    if !is_root() {
        // не root, но на линуксе может висеть cap_net_raw от setcap
        #[cfg(target_os = "linux")]
        drop_capabilities()?;
        return Ok(None);
    }

    let (uid, gid) = match from_real_ids().or_else(from_sudo) {
        Some(ids) => ids,
        None => match from_doas()? {
            Some(ids) => ids,
            None => lookup_user(c"nobody").map_err(|e| {
                e.context("run rarp through sudo or doas, then it switches back to your user")
            })?,
        },
    };

    // порядок важен: группы и gid меняем пока ещё можем, uid последним
    // SAFETY: обычные сисколлы, null + 0 для setgroups допустимо
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 {
            bail!("setgroups: {}", std::io::Error::last_os_error());
        }
        if libc::setgid(gid) != 0 {
            bail!("setgid({gid}): {}", std::io::Error::last_os_error());
        }
        if libc::setuid(uid) != 0 {
            bail!("setuid({uid}): {}", std::io::Error::last_os_error());
        }
        // проверяю, что назад в root уже не вернуться
        if libc::setuid(0) == 0 || libc::geteuid() == 0 {
            bail!("still able to regain root after dropping privileges");
        }
    }

    Ok(Some(Dropped { uid, gid }))
}

// setuid-бинарь: euid уже root, а реальный пользователь - тот, кто запустил
fn from_real_ids() -> Option<(libc::uid_t, libc::gid_t)> {
    // SAFETY: обычные сисколлы без аргументов
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    (uid != 0 && gid != 0).then_some((uid, gid))
}

// кто запустил через sudo. sudo из-под root не считается
fn from_sudo() -> Option<(libc::uid_t, libc::gid_t)> {
    let uid: libc::uid_t = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid: libc::gid_t = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    (uid != 0 && gid != 0).then_some((uid, gid))
}

// doas (BSD, Alpine) кладёт только имя пользователя. doas из-под root не считается
fn from_doas() -> Result<Option<(libc::uid_t, libc::gid_t)>> {
    let Ok(name) = std::env::var("DOAS_USER") else {
        return Ok(None);
    };
    if name.is_empty() || name == "root" {
        return Ok(None);
    }
    let Ok(cname) = std::ffi::CString::new(name) else {
        return Ok(None);
    };
    lookup_user(&cname).map(Some)
}

fn lookup_user(name: &CStr) -> Result<(libc::uid_t, libc::gid_t)> {
    // SAFETY: name - валидная C-строка. getpwnam отдаёт статический буфер,
    // поля копирую сразу, других потоков в этот момент ещё нет.
    unsafe {
        let pw = libc::getpwnam(name.as_ptr());
        if pw.is_null() {
            bail!(
                "user {} does not exist, nobody to drop root to",
                name.to_string_lossy()
            );
        }
        let (uid, gid) = ((*pw).pw_uid, (*pw).pw_gid);
        if uid == 0 || gid == 0 {
            bail!("user {} maps to uid or gid 0", name.to_string_lossy());
        }
        Ok((uid, gid))
    }
}

// Обнуляю permitted/effective/inheritable: бинарь с `setcap cap_net_raw+ep`
// отдаёт capability сразу после открытия сокета.
#[cfg(target_os = "linux")]
fn drop_capabilities() -> Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;

    let mut hdr = Header {
        version: VERSION_3,
        pid: 0,
    };
    let data = [Data::default(); 2];
    // SAFETY: заголовок + массив из двух Data - это ABI v3 у capset(2)
    let rc = unsafe { libc::syscall(libc::SYS_capset, &raw mut hdr, data.as_ptr()) };
    if rc != 0 {
        bail!("capset: {}", std::io::Error::last_os_error());
    }
    Ok(())
}
