#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <mutex>
#include <condition_variable>
#include <chrono>

struct UploadFileInfo {
    const char* file_path;
    const char* relative_path;
};

struct TaskInfo {
    const char* id;
    const char* path;
};

struct BridgeState {
    void* vtable0;
    void* vtable1;
    void* vtable2;
    void* vtable3;

    std::mutex mu;
    std::condition_variable cv;
    bool connected = false;
    int conn_mode = 0; // 1=LAN, 2=WAN, 4=Relay
    bool done = false;
    int upload_status = -1;
    std::string upload_msg;
    bool broken = false;
    int broken_reason = 0;
    int verbose = 0;
    uint64_t file_size = 0;
    std::chrono::steady_clock::time_point upload_start;
    std::chrono::steady_clock::time_point last_prog_log;
};

static BridgeState* from_base(void* self, ptrdiff_t offset) {
    return reinterpret_cast<BridgeState*>(reinterpret_cast<char*>(self) - offset);
}

static const char* mode_name(int mode) {
    if (mode == 1) return "LAN";
    if (mode == 2) return "WAN";
    if (mode == 4) return "Relay";
    return "Unknown";
}

// Base 0 callbacks (offset 0)
static void cb_dtor(void*, unsigned int) {}

static void cb_on_read_err(void* self, const char* path, int status, const char* msg) {
    auto* st = from_base(self, 0);
    fprintf(stderr, "[wxp2p] OnReadFileError: path=%s status=%d msg=%s\n",
            path ? path : "", status, msg ? msg : "");
    fflush(stderr);
    std::lock_guard<std::mutex> lk(st->mu);
    st->upload_status = status ? status : -1;
    st->upload_msg = msg ? msg : "read file error";
    st->done = true;
    st->cv.notify_all();
}

static void cb_will_start_upload(void* self, const void*, size_t count) {
    auto* st = from_base(self, 0);
    if (st->verbose) {
        fprintf(stderr, "[wxp2p] WillStartUploadTasks: count=%zu\n", count);
        fflush(stderr);
    }
}

static void cb_on_upload_done(void* self, const TaskInfo* task, int status, const char* msg) {
    auto* st = from_base(self, 0);
    const char* tid = (task && task->id) ? task->id : "";
    const char* tpath = (task && task->path) ? task->path : "";
    auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - st->upload_start).count();
    fprintf(stderr, "[wxp2p] OnUploadTaskDone: path=%s status=%d elapsed=%.2fs msg=%s\n",
            tpath, status, elapsed, msg ? msg : "");
    fflush(stderr);
    std::lock_guard<std::mutex> lk(st->mu);
    st->upload_status = status;
    st->upload_msg = msg ? msg : "";
    st->done = true;
    st->cv.notify_all();
}

static void cb_on_upload_progress(void* self, const TaskInfo*, uint64_t chunk_bytes, uint64_t sent_bytes) {
    auto* st = from_base(self, 0);
    auto now = std::chrono::steady_clock::now();
    double since_last = std::chrono::duration<double>(now - st->last_prog_log).count();
    uint64_t total = st->file_size ? st->file_size : sent_bytes;
    if (st->verbose || since_last >= 2.0 || sent_bytes >= total) {
        st->last_prog_log = now;
        double elapsed = std::chrono::duration<double>(now - st->upload_start).count();
        double mb_done = sent_bytes / (1024.0 * 1024.0);
        double mb_tot = total / (1024.0 * 1024.0);
        double pct = total ? (sent_bytes * 100.0 / total) : 0.0;
        double speed = (elapsed > 0.05) ? (mb_done / elapsed) : 0.0;
        fprintf(stderr, "[wxp2p] Progress: %.2f / %.2f MB (%.1f%%, %.2f MB/s, mode=%s)\n",
                mb_done, mb_tot, pct > 100.0 ? 100.0 : pct, speed, mode_name(st->conn_mode));
        fflush(stderr);
    }
}

static void cb_on_connected(void* self, int mode) {
    auto* st = from_base(self, 0);
    fprintf(stderr, "[wxp2p] OnConnected: %s (mode=%d)\n", mode_name(mode), mode);
    fflush(stderr);
    std::lock_guard<std::mutex> lk(st->mu);
    st->connected = true;
    // Prefer LAN(1) > WAN(2) > Relay(4)
    if (st->conn_mode == 0 || mode < st->conn_mode) {
        st->conn_mode = mode;
    }
    st->cv.notify_all();
}

static void cb_on_broken(void* self, int reason) {
    auto* st = from_base(self, 0);
    fprintf(stderr, "[wxp2p] OnConnectBroken: reason=%d\n", reason);
    fflush(stderr);
    std::lock_guard<std::mutex> lk(st->mu);
    st->broken = true;
    st->broken_reason = reason;
    if (!st->done) {
        st->upload_status = -2;
        st->upload_msg = "connection broken";
        st->done = true;
    }
    st->cv.notify_all();
}

static void cb_on_end_info(void* self, uint64_t room_id, const char*, size_t len) {
    auto* st = from_base(self, 0);
    if (st->verbose) {
        fprintf(stderr, "[wxp2p] OnConnectEndInfo: room_id=%llu len=%zu\n",
                (unsigned long long)room_id, len);
        fflush(stderr);
    }
}

// Base 1 callbacks (offset 8)
static void cb_will_start_dl(void*, const void*, size_t) {}
static void cb_on_dl_done(void*, const TaskInfo*, int, const char*) {}
static void cb_on_dl_prog(void*, const TaskInfo*, uint64_t, uint64_t) {}

// Base 2 callbacks (offset 16)
static void cb_on_msg(void* self, const char*, size_t len) {
    auto* st = from_base(self, 16);
    if (st->verbose) {
        fprintf(stderr, "[wxp2p] OnMessage: len=%zu\n", len);
        fflush(stderr);
    }
}
static void cb_on_msg_sent(void* self, int id, bool success, const char* msg) {
    auto* st = from_base(self, 16);
    if (st->verbose) {
        fprintf(stderr, "[wxp2p] OnMessageSent: id=%d success=%d msg=%s\n",
                id, (int)success, msg ? msg : "");
        fflush(stderr);
    }
}

// Base 3 callbacks (offset 24)
static void cb_log(void* self, int level, const char* msg, size_t len) {
    auto* st = from_base(self, 24);
    if (st->verbose && msg) {
        fprintf(stderr, "[flurry:%d] %.*s\n", level, (int)len, msg);
        fflush(stderr);
    }
}

static void* g_vt0[8] = {
    (void*)cb_dtor,
    (void*)cb_on_read_err,
    (void*)cb_will_start_upload,
    (void*)cb_on_upload_done,
    (void*)cb_on_upload_progress,
    (void*)cb_on_connected,
    (void*)cb_on_broken,
    (void*)cb_on_end_info,
};
static void* g_vt1[4] = {
    (void*)cb_dtor,
    (void*)cb_will_start_dl,
    (void*)cb_on_dl_done,
    (void*)cb_on_dl_prog,
};
static void* g_vt2[3] = {
    (void*)cb_dtor,
    (void*)cb_on_msg,
    (void*)cb_on_msg_sent,
};
static void* g_vt3[2] = {
    (void*)cb_dtor,
    (void*)cb_log,
};

typedef void* (*FnCtor)(void*, const char*, const char*, void*, const char*, size_t);
typedef void  (*FnUploadFiles)(void*, const UploadFileInfo*, size_t);
typedef void  (*FnDtor)(void*);

extern "C" __declspec(dllexport) int wxp2p_send_file(
    const char* flurry_dir,
    const char* dl_dir,
    const char* tmp_dir,
    const char* dispatch_buf,
    size_t dispatch_len,
    const char* file_path,
    int connect_timeout_sec,
    int upload_timeout_sec,
    char* out_mode,
    size_t out_mode_cap,
    char* out_err,
    size_t out_err_cap,
    int verbose
) {
    SetDllDirectoryA(flurry_dir);
    std::string dll_path = std::string(flurry_dir) + "\\flurry.dll";
    HMODULE mod = LoadLibraryA(dll_path.c_str());
    if (!mod) {
        snprintf(out_err, out_err_cap, "LoadLibraryA(flurry.dll) failed: %lu", GetLastError());
        return -10;
    }

    auto ctor = (FnCtor)GetProcAddress(mod, "??0FlurryWXP2P@flurry@@QEAA@PEBD0PEAVIFlurryWXP2PDelegate@1@0_K@Z");
    auto upload = (FnUploadFiles)GetProcAddress(mod, "?UploadFiles@FlurryWXP2P@flurry@@UEAAXPEBUUploadFileInfo@2@_K@Z");
    auto dtor = (FnDtor)GetProcAddress(mod, "??1FlurryWXP2P@flurry@@UEAA@XZ");
    if (!ctor || !upload || !dtor) {
        snprintf(out_err, out_err_cap, "Missing FlurryWXP2P exports in flurry.dll");
        return -11;
    }

    BridgeState st;
    st.vtable0 = g_vt0;
    st.vtable1 = g_vt1;
    st.vtable2 = g_vt2;
    st.vtable3 = g_vt3;
    st.verbose = verbose;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExA(file_path, GetFileExInfoStandard, &fad)) {
        st.file_size = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    }

    alignas(16) unsigned char instance[64] = {0};
    ctor(instance, dl_dir, tmp_dir, &st, dispatch_buf, dispatch_len);

    // Wait for initial OnConnected (LAN/WAN/Relay)
    {
        std::unique_lock<std::mutex> lk(st.mu);
        bool ok = st.cv.wait_for(lk, std::chrono::seconds(connect_timeout_sec), [&] {
            return st.connected || st.broken;
        });
        if (!ok || !st.connected) {
            snprintf(out_err, out_err_cap, st.broken ? "Connection broken before OnConnected" : "Timeout waiting for OnConnected");
            lk.unlock();
            dtor(instance);
            return -20;
        }
        // For files >= 5 MB, wait up to 6s for Relay -> LAN/WAN direct upgrade before starting upload
        if (st.conn_mode == 4 && st.file_size >= 5ULL * 1024 * 1024) {
            st.cv.wait_for(lk, std::chrono::milliseconds(6000), [&] {
                return st.conn_mode == 1 || st.conn_mode == 2 || st.broken;
            });
        }
        snprintf(out_mode, out_mode_cap, "%s", mode_name(st.conn_mode));
    }

    st.upload_start = std::chrono::steady_clock::now();
    st.last_prog_log = st.upload_start - std::chrono::seconds(10);

    UploadFileInfo info;
    info.file_path = file_path;
    info.relative_path = nullptr;
    upload(instance, &info, 1);

    int rc = 0;
    {
        std::unique_lock<std::mutex> lk(st.mu);
        bool ok = st.cv.wait_for(lk, std::chrono::seconds(upload_timeout_sec), [&] {
            return st.done;
        });
        if (!ok) {
            snprintf(out_err, out_err_cap, "Timeout waiting for upload completion");
            rc = -30;
        } else if (st.upload_status != 0) {
            snprintf(out_err, out_err_cap, "Upload failed (status=%d): %s", st.upload_status, st.upload_msg.c_str());
            rc = st.upload_status;
        }
        snprintf(out_mode, out_mode_cap, "%s", mode_name(st.conn_mode));
    }

    Sleep(500);
    dtor(instance);
    return rc;
}
