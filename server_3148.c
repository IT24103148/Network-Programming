/*
 * IE2102 - Network Programming Assignment
 * Secure Multiprocessor TCP Server
 * Registration: IT24103148
 * SID: 4103
 * PORT: 50148
 * Hostname: surani
 * Username: surani
 * File: server_3148.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ─── Configuration ─────────────────────────────────────────── */
#define PORT            50148
#define SID             "4103"
#define REGNO           "IT24103148"
#define USERNAME        "surani"
#define HOSTNAME        "surani"
#define LOG_FILE        "server_IT24103148.log"
#define DATA_DIR        "/srv/ie2102/IT24103148/surani"
#define USER_DB         "/srv/ie2102/IT24103148/surani/users.db"
#define TOKEN_DB        "/srv/ie2102/IT24103148/surani/tokens.db"
#define MAX_PAYLOAD     4096
#define MAX_BUF         8192
#define TOKEN_EXPIRE    300   /* 5 minutes in seconds */
#define MAX_LOGIN_FAIL  5
#define RATE_LIMIT_MAX  20    /* max requests per minute */
#define BACKLOG         20

/* ─── Helpers ────────────────────────────────────────────────── */

/* Simple DJB2-based salted hash (no OpenSSL dependency) */
static void hash_password(const char *salt, const char *pass, char *out, size_t outsz) {
    unsigned long h = 5381;
    const char *p;
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s%s", salt, pass);
    for (p = tmp; *p; p++)
        h = ((h << 5) + h) ^ (unsigned char)*p;
    snprintf(out, outsz, "%08lx", h);
}

static void gen_salt(char *salt, size_t len) {
    static const char chars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    size_t i;
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    for (i = 0; i < len - 1; i++)
        salt[i] = chars[rand() % (sizeof(chars) - 1)];
    salt[len - 1] = '\0';
}

static void gen_token(char *tok, size_t len) {
    gen_salt(tok, len);
}

static void timestamp(char *buf, size_t sz) {
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    strftime(buf, sz, "%Y-%m-%d %H:%M:%S", tm);
}

/* ─── Logging ────────────────────────────────────────────────── */
static void log_event(const char *client_ip, int client_port,
                      const char *user, const char *cmd, const char *result) {
    FILE *f = fopen(LOG_FILE, "a");
    if (!f) return;
    char ts[32];
    timestamp(ts, sizeof(ts));
    fprintf(f, "[%s] HOST=%s IP=%s:%d PID=%d USER=%s CMD=%s RESULT=%s\n",
            ts, HOSTNAME, client_ip, client_port, (int)getpid(),
            user ? user : "-", cmd ? cmd : "-", result ? result : "-");
    fclose(f);
}

/* ─── Directory / file helpers ───────────────────────────────── */
static void ensure_dirs(void) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "mkdir -p %s", DATA_DIR);
    if(system(cmd) != 0) {
        fprintf(stderr, "[WARN] Could not create data dir: %s\n", DATA_DIR);
    }
}

/* ─── User DB helpers ────────────────────────────────────────── */
/* Format per line: username:salt:hash:failcount:locked */
typedef struct {
    char username[64];
    char salt[16];
    char hash[32];
    int  fail_count;
    int  locked;
} UserRecord;

static int load_user(const char *username, UserRecord *rec) {
    FILE *f = fopen(USER_DB, "r");
    if (!f) return 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\n")] = '\0';
        char copy[256];
        strncpy(copy, line, sizeof(copy)-1);
        copy[sizeof(copy)-1] = '\0';
        char *tok = strtok(copy, ":");
        if (!tok) continue;
        if (strcmp(tok, username) != 0) continue;
        strncpy(rec->username, tok, sizeof(rec->username)-1);
        rec->username[sizeof(rec->username)-1] = '\0';
        tok = strtok(NULL, ":"); if (!tok) break;
        strncpy(rec->salt, tok, sizeof(rec->salt)-1);
        rec->salt[sizeof(rec->salt)-1] = '\0';
        tok = strtok(NULL, ":"); if (!tok) break;
        strncpy(rec->hash, tok, sizeof(rec->hash)-1);
        rec->hash[sizeof(rec->hash)-1] = '\0';
        tok = strtok(NULL, ":"); if (!tok) break;
        rec->fail_count = atoi(tok);
        tok = strtok(NULL, ":"); if (!tok) break;
        rec->locked = atoi(tok);
        fclose(f);
        return 1;
    }
    fclose(f);
    return 0;
}

static void save_user(UserRecord *rec) {
    FILE *f = fopen(USER_DB, "r");
    char lines[100][256];
    int n = 0;
    if (f) {
        while (n < 100 && fgets(lines[n], sizeof(lines[n]), f)) {
            lines[n][strcspn(lines[n], "\n")] = '\0';
            n++;
        }
        fclose(f);
    }
    char newline[256];
    snprintf(newline, sizeof(newline), "%s:%s:%s:%d:%d",
             rec->username, rec->salt, rec->hash, rec->fail_count, rec->locked);
    int found = 0;
    for (int i = 0; i < n; i++) {
        char tmp[256];
        strncpy(tmp, lines[i], sizeof(tmp)-1);
        tmp[sizeof(tmp)-1] = '\0';
        char *t = strtok(tmp, ":");
        if (t && strcmp(t, rec->username) == 0) {
            strncpy(lines[i], newline, sizeof(lines[i])-1);
            lines[i][sizeof(lines[i])-1] = '\0';
            found = 1;
            break;
        }
    }
    if (!found && n < 100) {
        strncpy(lines[n], newline, sizeof(lines[0])-1);
        lines[n][sizeof(lines[0])-1] = '\0';
        n++;
    }
    f = fopen(USER_DB, "w");
    if (!f) return;
    for (int i = 0; i < n; i++) fprintf(f, "%s\n", lines[i]);
    fclose(f);
}

/* ─── Token DB helpers ───────────────────────────────────────── */
typedef struct {
    char token[64];
    char username[64];
    time_t last_active;
} TokenRecord;

static int load_token(const char *token, TokenRecord *rec) {
    FILE *f = fopen(TOKEN_DB, "r");
    if (!f) return 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\n")] = '\0';
        char copy[256];
        strncpy(copy, line, sizeof(copy)-1);
        copy[sizeof(copy)-1] = '\0';
        char *t = strtok(copy, ":");
        if (!t) continue;
        if (strcmp(t, token) != 0) continue;
        strncpy(rec->token, t, sizeof(rec->token)-1);
        rec->token[sizeof(rec->token)-1] = '\0';
        t = strtok(NULL, ":"); if (!t) break;
        strncpy(rec->username, t, sizeof(rec->username)-1);
        rec->username[sizeof(rec->username)-1] = '\0';
        t = strtok(NULL, ":"); if (!t) break;
        rec->last_active = (time_t)atol(t);
        fclose(f);
        return 1;
    }
    fclose(f);
    return 0;
}

static void save_token(TokenRecord *rec) {
    FILE *f = fopen(TOKEN_DB, "r");
    char lines[200][256];
    int n = 0;
    if (f) {
        while (n < 200 && fgets(lines[n], sizeof(lines[n]), f)) {
            lines[n][strcspn(lines[n], "\n")] = '\0';
            n++;
        }
        fclose(f);
    }
    char newline[256];
    snprintf(newline, sizeof(newline), "%s:%s:%ld",
             rec->token, rec->username, (long)rec->last_active);
    int found = 0;
    for (int i = 0; i < n; i++) {
        char tmp[256];
        strncpy(tmp, lines[i], sizeof(tmp)-1);
        tmp[sizeof(tmp)-1] = '\0';
        char *t = strtok(tmp, ":");
        if (t && strcmp(t, rec->token) == 0) {
            strncpy(lines[i], newline, sizeof(lines[i])-1);
            lines[i][sizeof(lines[i])-1] = '\0';
            found = 1;
            break;
        }
    }
    if (!found && n < 200) {
        strncpy(lines[n], newline, sizeof(lines[0])-1);
        lines[n][sizeof(lines[0])-1] = '\0';
        n++;
    }
    f = fopen(TOKEN_DB, "w");
    if (!f) return;
    for (int i = 0; i < n; i++) fprintf(f, "%s\n", lines[i]);
    fclose(f);
}

static void delete_token(const char *token) {
    FILE *f = fopen(TOKEN_DB, "r");
    char lines[200][256];
    int n = 0;
    if (f) {
        while (n < 200 && fgets(lines[n], sizeof(lines[n]), f)) {
            lines[n][strcspn(lines[n], "\n")] = '\0';
            n++;
        }
        fclose(f);
    }
    f = fopen(TOKEN_DB, "w");
    if (!f) return;
    for (int i = 0; i < n; i++) {
        char tmp[256];
        strncpy(tmp, lines[i], sizeof(tmp)-1);
        tmp[sizeof(tmp)-1] = '\0';
        char *t = strtok(tmp, ":");
        if (t && strcmp(t, token) == 0) continue;
        fprintf(f, "%s\n", lines[i]);
    }
    fclose(f);
}

/* ─── Protocol: send response ─────────────────────────────────── */
static void send_ok(int fd, const char *code, const char *msg) {
    char buf[512];
    snprintf(buf, sizeof(buf), "OK %s SID:%s %s\n", code, SID, msg);
    send(fd, buf, strlen(buf), 0);
}

static void send_err(int fd, const char *code, const char *msg) {
    char buf[512];
    snprintf(buf, sizeof(buf), "ERR %s SID:%s %s\n", code, SID, msg);
    send(fd, buf, strlen(buf), 0);
}

/* ─── Username validation ─────────────────────────────────────── */
static int valid_username(const char *u) {
    if (!u || strlen(u) < 3 || strlen(u) > 32) return 0;
    for (const char *p = u; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '_') return 0;
    return 1;
}

/* ─── recv_exact: handle partial recv ────────────────────────── */
static int recv_exact(int fd, char *buf, int n) {
    int total = 0;
    while (total < n) {
        int r = recv(fd, buf + total, n - total, 0);
        if (r <= 0) return r;
        total += r;
    }
    return total;
}

/* ─── Client session handler ─────────────────────────────────── */
static void handle_client(int cfd, const char *client_ip, int client_port) {
    char session_token[64] = {0};
    char session_user[64]  = {0};
    int  req_count = 0;
    time_t window_start = time(NULL);
    char buf[MAX_BUF];

    /* Send welcome banner */
    char banner[128];
    snprintf(banner, sizeof(banner),
             "OK 100 SID:%s Welcome to IE2102 Server | HOST:%s | RegNo:%s\n",
             SID, HOSTNAME, REGNO);
    send(cfd, banner, strlen(banner), 0);

    while (1) {
        /* ── Rate limiting ── */
        time_t now = time(NULL);
        if (now - window_start >= 60) {
            req_count = 0;
            window_start = now;
        }
        if (req_count >= RATE_LIMIT_MAX) {
            send_err(cfd, "429", "Rate limit exceeded. Try after 60s.");
            log_event(client_ip, client_port,
                      session_user[0] ? session_user : NULL, "RATE_LIMIT", "BLOCKED");
            break;
        }

        /* ── Read LEN header ── */
        memset(buf, 0, sizeof(buf));
        char hdr[32] = {0};
        int idx = 0;
        while (idx < (int)sizeof(hdr) - 1) {
            char c;
            int r = recv(cfd, &c, 1, 0);
            if (r <= 0) goto done;
            if (c == '\n') break;
            if (c != '\r') hdr[idx++] = c;
        }
        hdr[idx] = '\0';

        if (strncmp(hdr, "LEN:", 4) != 0) {
            send_err(cfd, "400", "Invalid framing. Expected LEN:<n>");
            log_event(client_ip, client_port, NULL, hdr, "INVALID_FRAME");
            continue;
        }

        int hdr_len = atoi(hdr + 4);
        if (hdr_len <= 0) {
            send_err(cfd, "400", "Invalid length value.");
            continue;
        }
        if (hdr_len > MAX_PAYLOAD) {
            send_err(cfd, "413", "Payload too large. Max 4096 bytes.");
            log_event(client_ip, client_port, NULL, "OVERSIZED", "REJECTED");
            int drain = hdr_len;
            char dbuf[256];
            while (drain > 0) {
                int r = recv(cfd, dbuf, drain > 256 ? 256 : drain, 0);
                if (r <= 0) goto done;
                drain -= r;
            }
            continue;
        }

        /* ── Read exact payload ── */
        int r = recv_exact(cfd, buf, hdr_len);
        if (r <= 0) goto done;
        buf[hdr_len] = '\0';
        req_count++;

        /* Strip trailing whitespace */
        char *cmd = buf;
        while (*cmd == ' ') cmd++;
        int clen = strlen(cmd);
        while (clen > 0 && (cmd[clen-1] == '\n' || cmd[clen-1] == '\r' || cmd[clen-1] == ' '))
            cmd[--clen] = '\0';

        log_event(client_ip, client_port,
                  session_user[0] ? session_user : NULL, cmd, "RECV");

        /* ── Parse command ── */

        /* REGISTER <user> <pass> */
        if (strncmp(cmd, "REGISTER ", 9) == 0) {
            char user[64]={0}, pass[64]={0};
            if (sscanf(cmd + 9, "%63s %63s", user, pass) != 2) {
                send_err(cfd, "400", "Usage: REGISTER <user> <pass>");
                continue;
            }
            if (!valid_username(user)) {
                send_err(cfd, "400", "Invalid username. Use 3-32 alphanumeric/_.");
                continue;
            }
            UserRecord rec;
            if (load_user(user, &rec)) {
                send_err(cfd, "409", "Username already exists.");
                log_event(client_ip, client_port, user, "REGISTER", "ALREADY_EXISTS");
                continue;
            }
            char salt[16], hash[32];
            gen_salt(salt, sizeof(salt));
            hash_password(salt, pass, hash, sizeof(hash));
            memset(&rec, 0, sizeof(rec));
            strncpy(rec.username, user, sizeof(rec.username)-1);
            strncpy(rec.salt,     salt, sizeof(rec.salt)-1);
            strncpy(rec.hash,     hash, sizeof(rec.hash)-1);
            rec.fail_count = 0;
            rec.locked     = 0;
            save_user(&rec);
            send_ok(cfd, "201", "User registered successfully.");
            log_event(client_ip, client_port, user, "REGISTER", "OK");
        }

        /* LOGIN <user> <pass> */
        else if (strncmp(cmd, "LOGIN ", 6) == 0) {
            char user[64]={0}, pass[64]={0};
            if (sscanf(cmd + 6, "%63s %63s", user, pass) != 2) {
                send_err(cfd, "400", "Usage: LOGIN <user> <pass>");
                continue;
            }
            UserRecord rec;
            if (!load_user(user, &rec)) {
                send_err(cfd, "401", "Invalid credentials.");
                log_event(client_ip, client_port, user, "LOGIN", "USER_NOT_FOUND");
                continue;
            }
            if (rec.locked) {
                send_err(cfd, "403", "Account locked due to too many failed attempts.");
                log_event(client_ip, client_port, user, "LOGIN", "LOCKED");
                continue;
            }
            char hash[32];
            hash_password(rec.salt, pass, hash, sizeof(hash));
            if (strcmp(hash, rec.hash) != 0) {
                rec.fail_count++;
                if (rec.fail_count >= MAX_LOGIN_FAIL) rec.locked = 1;
                save_user(&rec);
                if (rec.locked) {
                    send_err(cfd, "403", "Too many failed attempts. Account locked.");
                    log_event(client_ip, client_port, user, "LOGIN", "LOCKED_NOW");
                } else {
                    char msg[64];
                    snprintf(msg, sizeof(msg), "Invalid credentials. Attempt %d/%d.",
                             rec.fail_count, MAX_LOGIN_FAIL);
                    send_err(cfd, "401", msg);
                    log_event(client_ip, client_port, user, "LOGIN", "FAIL");
                }
                continue;
            }
            /* Success — reset fail count */
            rec.fail_count = 0;
            rec.locked     = 0;
            save_user(&rec);
            char tok[64];
            gen_token(tok, sizeof(tok));
            TokenRecord trec;
            strncpy(trec.token,    tok,  sizeof(trec.token)-1);
            strncpy(trec.username, user, sizeof(trec.username)-1);
            trec.last_active = time(NULL);
            save_token(&trec);
            strncpy(session_token, tok,  sizeof(session_token)-1);
            strncpy(session_user,  user, sizeof(session_user)-1);
            char msg[128];
            snprintf(msg, sizeof(msg), "Login successful. Token: %s", tok);
            send_ok(cfd, "200", msg);
            log_event(client_ip, client_port, user, "LOGIN", "OK");
        }

        /* LOGOUT */
        else if (strcmp(cmd, "LOGOUT") == 0) {
            if (!session_token[0]) {
                send_err(cfd, "401", "Not logged in.");
                continue;
            }
            delete_token(session_token);
            log_event(client_ip, client_port, session_user, "LOGOUT", "OK");
            memset(session_token, 0, sizeof(session_token));
            memset(session_user,  0, sizeof(session_user));
            send_ok(cfd, "200", "Logged out successfully.");
        }

        /* QUIT / EXIT */
        else if (strcmp(cmd, "QUIT") == 0 || strcmp(cmd, "EXIT") == 0) {
            send_ok(cfd, "200", "Goodbye.");
            log_event(client_ip, client_port,
                      session_user[0] ? session_user : NULL, cmd, "DISCONNECTED");
            break;
        }

        /* ── Protected commands — require valid non-expired token ── */
        else {
            if (!session_token[0]) {
                send_err(cfd, "401", "Authentication required. Please LOGIN first.");
                log_event(client_ip, client_port, NULL, cmd, "UNAUTH");
                continue;
            }
            TokenRecord trec;
            if (!load_token(session_token, &trec)) {
                send_err(cfd, "401", "Invalid session token.");
                memset(session_token, 0, sizeof(session_token));
                memset(session_user,  0, sizeof(session_user));
                continue;
            }
            if (time(NULL) - trec.last_active > TOKEN_EXPIRE) {
                delete_token(session_token);
                memset(session_token, 0, sizeof(session_token));
                memset(session_user,  0, sizeof(session_user));
                send_err(cfd, "440", "Session expired. Please LOGIN again.");
                log_event(client_ip, client_port, trec.username, cmd, "SESSION_EXPIRED");
                continue;
            }
            /* Refresh token activity */
            trec.last_active = time(NULL);
            save_token(&trec);

            /* ECHO <msg> */
            if (strncmp(cmd, "ECHO ", 5) == 0) {
                send_ok(cfd, "200", cmd + 5);
                log_event(client_ip, client_port, session_user, "ECHO", "OK");
            }
            /* TIME */
            else if (strcmp(cmd, "TIME") == 0) {
                char ts[32];
                timestamp(ts, sizeof(ts));
                send_ok(cfd, "200", ts);
                log_event(client_ip, client_port, session_user, "TIME", "OK");
            }
            /* WHOAMI */
            else if (strcmp(cmd, "WHOAMI") == 0) {
                send_ok(cfd, "200", session_user);
                log_event(client_ip, client_port, session_user, "WHOAMI", "OK");
            }
            /* Unknown */
            else {
                send_err(cfd, "404", "Unknown command.");
                log_event(client_ip, client_port, session_user, cmd, "UNKNOWN_CMD");
            }
        }
    }

done:
    close(cfd);
}

/* ─── SIGCHLD handler ────────────────────────────────────────── */
static void sigchld_handler(int sig) {
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0);
}

/* ─── Main ───────────────────────────────────────────────────── */
int main(void) {
    ensure_dirs();

    struct sigaction sa;
    sa.sa_handler = sigchld_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);

    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) { perror("socket"); exit(1); }

    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(PORT);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); exit(1);
    }
    if (listen(sfd, BACKLOG) < 0) {
        perror("listen"); exit(1);
    }

    printf("============================================\n");
    printf("  IE2102 Network Programming Assignment\n");
    printf("  RegNo  : %s\n", REGNO);
    printf("  SID    : %s\n", SID);
    printf("  HOST   : %s\n", HOSTNAME);
    printf("  PORT   : %d\n", PORT);
    printf("  User   : %s\n", USERNAME);
    printf("  DataDir: %s\n", DATA_DIR);
    printf("  LogFile: %s\n", LOG_FILE);
    printf("============================================\n");
    fflush(stdout);

    log_event("0.0.0.0", 0, NULL, "SERVER_START", "OK");

    while (1) {
        struct sockaddr_in cli_addr;
        socklen_t cli_len = sizeof(cli_addr);
        int cfd = accept(sfd, (struct sockaddr *)&cli_addr, &cli_len);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue;
        }

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cli_addr.sin_addr, client_ip, sizeof(client_ip));
        int client_port = ntohs(cli_addr.sin_port);

        printf("[SERVER] New connection: %s:%d\n", client_ip, client_port);
        fflush(stdout);
        log_event(client_ip, client_port, NULL, "CONNECT", "ACCEPTED");

        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            close(cfd);
            continue;
        }
        if (pid == 0) {
            /* Child process */
            close(sfd);
            handle_client(cfd, client_ip, client_port);
            exit(0);
        }
        /* Parent process — close client fd and loop back */
        close(cfd);
    }

    close(sfd);
    return 0;
}
