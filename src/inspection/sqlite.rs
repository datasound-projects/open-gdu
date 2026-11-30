use anyhow::{Result, ensure};
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    fs::File,
    io::{Read, Seek, SeekFrom},
    ptr::null_mut,
};

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(
        name: *const c_char,
        db: *mut *mut c_void,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_deserialize(
        db: *mut c_void,
        name: *const c_char,
        data: *mut u8,
        size: i64,
        capacity: i64,
        flags: u32,
    ) -> c_int;
    fn sqlite3_limit(db: *mut c_void, category: c_int, limit: c_int) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut c_void,
        sql: *const c_char,
        len: c_int,
        stmt: *mut *mut c_void,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut c_void) -> c_int;
    fn sqlite3_step(stmt: *mut c_void) -> c_int;
    fn sqlite3_column_text(stmt: *mut c_void, pos: c_int) -> *const u8;
    fn sqlite3_progress_handler(
        db: *mut c_void,
        every: c_int,
        hook: unsafe extern "C" fn(*mut c_void) -> c_int,
        data: *mut c_void,
    );
}

struct Db(*mut c_void);
struct Query(*mut c_void);

impl Drop for Db {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                sqlite3_close(self.0);
            }
        }
    }
}

impl Drop for Query {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                sqlite3_finalize(self.0);
            }
        }
    }
}

pub(super) fn schema(file: &mut File, len: u64) -> Result<(Vec<(String, String)>, bool)> {
    const MAX: u64 = 12 << 20;
    ensure!(
        len <= MAX,
        "SQLite databases larger than 12 MiB show header metadata"
    );
    let mut bytes = Vec::with_capacity(len as usize);
    file.seek(SeekFrom::Start(0))?;
    file.take(MAX + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == len,
        "Database changed during inspection"
    );
    // An immutable memory copy prevents access to original WAL or journal files.
    const OPEN_MEMORY_RW_CREATE: c_int = 0x80 | 0x02 | 0x04;
    const DESERIALIZE_READONLY: u32 = 4;
    let mut steps: u32 = 0;
    let mut db = Db(null_mut());
    unsafe {
        ensure!(
            sqlite3_open_v2(
                c":memory:".as_ptr(),
                &mut db.0,
                OPEN_MEMORY_RW_CREATE,
                std::ptr::null()
            ) == 0,
            "SQLite preview is unavailable"
        );
        sqlite3_limit(db.0, 0, 1 << 20); // SQLITE_LIMIT_LENGTH
        sqlite3_progress_handler(
            db.0,
            1000,
            step_limit,
            std::ptr::from_mut(&mut steps).cast(),
        );
        ensure!(
            sqlite3_deserialize(
                db.0,
                c"main".as_ptr(),
                bytes.as_mut_ptr(),
                len as i64,
                len as i64,
                DESERIALIZE_READONLY
            ) == 0,
            "SQLite snapshot cannot be opened read-only"
        );
    }
    execute(&db, c"PRAGMA trusted_schema=OFF")?;
    let query = prepare(
        &db,
        c"SELECT name, type FROM sqlite_schema ORDER BY name LIMIT 201",
    )?;
    let mut rows = Vec::new();
    loop {
        match unsafe { sqlite3_step(query.0) } {
            101 => return Ok((rows, true)),
            100 if rows.len() < 200 => rows.push((column(&query, 0), column(&query, 1))),
            100 => return Ok((rows, false)),
            _ => {
                anyhow::bail!("SQLite schema could not be read. WAL-only changes are unavailable.")
            }
        }
    }
}

fn prepare(db: &Db, sql: &CStr) -> Result<Query> {
    let mut query = Query(null_mut());
    ensure!(
        unsafe { sqlite3_prepare_v2(db.0, sql.as_ptr(), -1, &mut query.0, null_mut()) } == 0,
        "SQLite schema could not be prepared from the snapshot"
    );
    Ok(query)
}

fn execute(db: &Db, sql: &CStr) -> Result<()> {
    let query = prepare(db, sql)?;
    ensure!(
        unsafe { sqlite3_step(query.0) } == 101,
        "Could not configure safe SQLite schema reading"
    );
    Ok(())
}

fn column(query: &Query, index: c_int) -> String {
    let value = unsafe { sqlite3_column_text(query.0, index) };
    if value.is_null() {
        return "—".into();
    }
    let text = unsafe { CStr::from_ptr(value.cast()) }.to_string_lossy();
    super::clean(&text, 240).replace(['\n', '\t'], " ")
}

unsafe extern "C" fn step_limit(data: *mut c_void) -> c_int {
    let count = unsafe { &mut *data.cast::<u32>() };
    *count += 1;
    i32::from(*count > 500)
}
