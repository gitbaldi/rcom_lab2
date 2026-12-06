/**
 * RCOM - Lab 2 - Parte 1
 * Aplicacao "download": cliente FTP simples (RFC 959) que descarrega UM ficheiro.
 *
 * Uso:
 *   ./download ftp://[<user>:<password>@]<host>/<url-path>
 *
 * Exemplos:
 *   ./download ftp://ftp.netlab.fe.up.pt/pub/teste.txt
 *   ./download ftp://rcom:rcom@ftp.netlab.fe.up.pt/var/ftp/pub/teste.txt
 *   ./download ftp://demo:password@test.rebex.net/readme.txt
 *
 * Passos (caso de uso unico):
 *   1. Interpretar o URL (RFC 1738)
 *   2. Resolver o nome do host -> IP (gethostbyname, DNS)
 *   3. Abrir a ligacao de CONTROLO (TCP, porta 21) e ler a resposta 220
 *   4. Autenticar: USER / PASS (anonymous se nao houver user no URL)
 *   5. TYPE I (modo binario)
 *   6. PASV -> resposta 227 (h1,h2,h3,h4,p1,p2) -> porta = p1*256 + p2
 *   7. Abrir a ligacao de DADOS (TCP) para esse IP:porta
 *   8. RETR <path> -> 150, ler os dados ate o servidor fechar a ligacao de dados
 *   9. Ler 226 (Transfer complete) na ligacao de controlo
 *  10. QUIT e fechar tudo. O ficheiro fica guardado na pasta atual (CWD).
 *
 * Em caso de erro, o programa indica em que FASE falhou.
 *
 * Compilar:  gcc -Wall -o download download.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define FTP_PORT    21
#define MAX_STR     512
#define MAX_REPLY   1024
#define BUF_SIZE    4096

/* Partes do URL */
struct url {
    char user[MAX_STR];
    char password[MAX_STR];
    char host[MAX_STR];
    char path[MAX_STR];      /* caminho completo, com a '/' inicial */
    char filename[MAX_STR];  /* ultimo componente do caminho */
    char ip[64];             /* preenchido depois do DNS */
};

/* Termina indicando a fase em que o download falhou */
static void fail(const char *phase, const char *detail) {
    fprintf(stderr, "\n[ERRO] Falhou na fase: %s\n", phase);
    if (detail && *detail)
        fprintf(stderr, "       Detalhe: %s\n", detail);
    exit(EXIT_FAILURE);
}

/* ------------------------------------------------------------------ */
/* 1. Parsing do URL: ftp://[<user>:<password>@]<host>/<url-path>      */
/* ------------------------------------------------------------------ */
static int parse_url(const char *input, struct url *u) {
    const char *prefix = "ftp://";
    memset(u, 0, sizeof(*u));

    if (strncmp(input, prefix, strlen(prefix)) != 0)
        return -1;

    const char *p = input + strlen(prefix);

    /* host termina na primeira '/' */
    const char *slash = strchr(p, '/');
    if (slash == NULL || *(slash + 1) == '\0')
        return -1;                       /* falta o caminho do ficheiro */

    /* Parte antes da '/': [user:password@]host  (o '@' e o ultimo antes da '/') */
    char authority[MAX_STR];
    size_t alen = slash - p;
    if (alen == 0 || alen >= sizeof(authority)) return -1;
    memcpy(authority, p, alen);
    authority[alen] = '\0';

    char *at = strrchr(authority, '@');
    if (at != NULL) {
        *at = '\0';
        char *colon = strchr(authority, ':');
        if (colon == NULL) return -1;     /* formato exige user:password@ */
        *colon = '\0';
        strncpy(u->user, authority, MAX_STR - 1);
        strncpy(u->password, colon + 1, MAX_STR - 1);
        strncpy(u->host, at + 1, MAX_STR - 1);
    } else {
        /* modo anonimo */
        strcpy(u->user, "anonymous");
        strcpy(u->password, "anonymous");
        strncpy(u->host, authority, MAX_STR - 1);
    }
    if (u->host[0] == '\0') return -1;

    /* Caminho absoluto (comeca em '/'), ex: /pub/teste.txt
       No servidor do netlab os ficheiros sao indicados com caminho absoluto
       (/pub/teste.txt em anonimo, /var/ftp/pub/teste.txt com rcom:rcom). */
    strncpy(u->path, slash, MAX_STR - 1);

    /* Nome do ficheiro = depois da ultima '/' */
    const char *last = strrchr(u->path, '/');
    strncpy(u->filename, last ? last + 1 : u->path, MAX_STR - 1);
    if (u->filename[0] == '\0') return -1;   /* URL termina em '/' -> nao e ficheiro */

    return 0;
}

/* ------------------------------------------------------------------ */
/* 2. DNS: nome -> IP (baseado em getip.c)                             */
/* ------------------------------------------------------------------ */
static int resolve_host(struct url *u) {
    struct hostent *h = gethostbyname(u->host);
    if (h == NULL) return -1;
    strncpy(u->ip, inet_ntoa(*((struct in_addr *) h->h_addr)), sizeof(u->ip) - 1);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Abrir ligacao TCP a ip:port (baseado em clientTCP.c)                */
/* ------------------------------------------------------------------ */
static int connect_tcp(const char *ip, int port) {
    int sockfd;
    struct sockaddr_in server_addr;

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = inet_addr(ip);   /* ordem de rede */
    server_addr.sin_port = htons(port);            /* ordem de rede */

    if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("socket()");
        return -1;
    }
    if (connect(sockfd, (struct sockaddr *) &server_addr, sizeof(server_addr)) < 0) {
        perror("connect()");
        close(sockfd);
        return -1;
    }
    return sockfd;
}

/* ------------------------------------------------------------------ */
/* Ler UMA resposta do servidor (pode ter varias linhas).              */
/* Resposta multi-linha: "123-texto" ... ate "123 texto".              */
/* Devolve o codigo (ex: 220) ou -1. Guarda a ultima linha em 'last'.  */
/* ------------------------------------------------------------------ */
static int read_reply(FILE *ctrl, char *last, size_t last_size) {
    char line[MAX_REPLY];
    int code = -1;
    char code_str[4] = {0};

    /* primeira linha com codigo: 3 digitos seguidos de ' ' ou '-' */
    while (1) {
        if (fgets(line, sizeof(line), ctrl) == NULL) return -1;
        printf("< %s", line);
        if (strlen(line) >= 4 &&
            line[0] >= '0' && line[0] <= '9' &&
            line[1] >= '0' && line[1] <= '9' &&
            line[2] >= '0' && line[2] <= '9' &&
            (line[3] == ' ' || line[3] == '-'))
            break;
    }
    memcpy(code_str, line, 3);
    code = atoi(code_str);

    if (line[3] == '-') {
        /* multi-linha: ler ate encontrar "<codigo> " no inicio da linha */
        while (1) {
            if (fgets(line, sizeof(line), ctrl) == NULL) return -1;
            printf("< %s", line);
            if (strncmp(line, code_str, 3) == 0 && line[3] == ' ')
                break;
        }
    }
    if (last) {
        strncpy(last, line, last_size - 1);
        last[last_size - 1] = '\0';
    }
    return code;
}

/* Enviar um comando terminado em CRLF ("\r\n") */
static int send_cmd(int sockfd, const char *cmd, const char *arg) {
    char buf[MAX_REPLY];
    if (arg)
        snprintf(buf, sizeof(buf), "%s %s\r\n", cmd, arg);
    else
        snprintf(buf, sizeof(buf), "%s\r\n", cmd);

    /* nao mostrar a password no ecra */
    if (strcmp(cmd, "PASS") == 0) printf("> PASS ****\n");
    else printf("> %s", buf);

    size_t len = strlen(buf);
    if (write(sockfd, buf, len) != (ssize_t) len) {
        perror("write()");
        return -1;
    }
    return 0;
}

/* Interpretar "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)" */
static int parse_pasv(const char *reply, char *ip, size_t ip_size, int *port) {
    int h1, h2, h3, h4, p1, p2;
    const char *start = strchr(reply, '(');
    if (start == NULL) return -1;
    if (sscanf(start, "(%d,%d,%d,%d,%d,%d)", &h1, &h2, &h3, &h4, &p1, &p2) != 6)
        return -1;
    snprintf(ip, ip_size, "%d.%d.%d.%d", h1, h2, h3, h4);
    *port = p1 * 256 + p2;
    return 0;
}

int main(int argc, char *argv[]) {
    struct url u;
    char reply[MAX_REPLY];
    int code;

    setvbuf(stdout, NULL, _IONBF, 0);   /* mostrar o dialogo FTP imediatamente */

    if (argc != 2) {
        fprintf(stderr, "Uso: %s ftp://[<user>:<password>@]<host>/<url-path>\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    /* ---- Fase 1: URL ---- */
    if (parse_url(argv[1], &u) != 0)
        fail("1 - interpretar o URL", "formato esperado: ftp://[<user>:<password>@]<host>/<url-path>");

    printf("Utilizador : %s\n", u.user);
    printf("Host       : %s\n", u.host);
    printf("Caminho    : %s\n", u.path);
    printf("Ficheiro   : %s\n", u.filename);

    /* ---- Fase 2: DNS ---- */
    if (resolve_host(&u) != 0) {
        herror("gethostbyname()");
        fail("2 - resolver o nome do host (DNS)", u.host);
    }
    printf("IP         : %s\n\n", u.ip);

    /* ---- Fase 3: ligacao de controlo ---- */
    int ctrl_fd = connect_tcp(u.ip, FTP_PORT);
    if (ctrl_fd < 0)
        fail("3 - abrir ligacao de controlo (porta 21)", u.ip);

    FILE *ctrl = fdopen(ctrl_fd, "r");   /* para ler linha a linha */
    if (ctrl == NULL)
        fail("3 - abrir ligacao de controlo", "fdopen()");

    code = read_reply(ctrl, reply, sizeof(reply));
    if (code != 220)
        fail("3 - boas-vindas do servidor (esperado 220)", reply);

    /* ---- Fase 4: autenticacao ---- */
    if (send_cmd(ctrl_fd, "USER", u.user) < 0)
        fail("4 - autenticacao (USER)", "erro a enviar");
    code = read_reply(ctrl, reply, sizeof(reply));
    if (code == 331) {
        /* servidor pede password */
        if (send_cmd(ctrl_fd, "PASS", u.password) < 0)
            fail("4 - autenticacao (PASS)", "erro a enviar");
        code = read_reply(ctrl, reply, sizeof(reply));
    }
    if (code != 230)
        fail("4 - autenticacao (esperado 230 Login successful)", reply);

    /* ---- Fase 5: modo binario ---- */
    if (send_cmd(ctrl_fd, "TYPE", "I") < 0)
        fail("5 - TYPE I", "erro a enviar");
    code = read_reply(ctrl, reply, sizeof(reply));
    if (code != 200)
        fail("5 - TYPE I (esperado 200)", reply);

    /* ---- Fase 6: modo passivo ---- */
    if (send_cmd(ctrl_fd, "PASV", NULL) < 0)
        fail("6 - modo passivo (PASV)", "erro a enviar");
    code = read_reply(ctrl, reply, sizeof(reply));
    if (code != 227)
        fail("6 - modo passivo (esperado 227)", reply);

    char data_ip[64];
    int data_port;
    if (parse_pasv(reply, data_ip, sizeof(data_ip), &data_port) != 0)
        fail("6 - interpretar resposta 227", reply);
    printf("  -> ligacao de dados em %s:%d\n", data_ip, data_port);

    /* ---- Fase 7: ligacao de dados ---- */
    int data_fd = connect_tcp(data_ip, data_port);
    if (data_fd < 0)
        fail("7 - abrir ligacao de dados", data_ip);

    /* ---- Fase 8: pedir o ficheiro ---- */
    if (send_cmd(ctrl_fd, "RETR", u.path) < 0)
        fail("8 - RETR", "erro a enviar");
    code = read_reply(ctrl, reply, sizeof(reply));
    if (code != 150 && code != 125)
        fail("8 - RETR (ficheiro nao existe ou sem permissao?)", reply);

    FILE *out = fopen(u.filename, "wb");
    if (out == NULL) {
        perror("fopen()");
        fail("8 - criar ficheiro local", u.filename);
    }

    char buf[BUF_SIZE];
    ssize_t n;
    long total = 0;
    while ((n = read(data_fd, buf, sizeof(buf))) > 0) {
        if (fwrite(buf, 1, n, out) != (size_t) n) {
            fclose(out);
            fail("8 - escrever ficheiro local", u.filename);
        }
        total += n;
    }
    if (n < 0) {
        perror("read()");
        fclose(out);
        fail("8 - receber dados", "erro na ligacao de dados");
    }
    fclose(out);
    close(data_fd);     /* o servidor ja fechou a ligacao de dados */
    printf("  -> recebidos %ld bytes\n", total);

    /* ---- Fase 9: confirmacao da transferencia ---- */
    code = read_reply(ctrl, reply, sizeof(reply));
    if (code != 226 && code != 250)
        fail("9 - fim da transferencia (esperado 226)", reply);

    /* ---- Fase 10: terminar ---- */
    send_cmd(ctrl_fd, "QUIT", NULL);
    read_reply(ctrl, reply, sizeof(reply));   /* 221 Goodbye */
    fclose(ctrl);                             /* fecha tambem ctrl_fd */

    printf("\nSUCESSO: ficheiro '%s' guardado (%ld bytes).\n", u.filename, total);
    return 0;
}
