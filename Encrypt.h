#ifndef CLOAK_ENCRYPTION_H
#define CLOAK_ENCRYPTION_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <time.h>

#define MAX_MESSAGE_LEN 1024
#define AES_KEY_SIZE 32
#define HMAC_SIZE 32
#define IV_SIZE 16

typedef enum {
    PACKET_CHAT = 1,
    PACKET_JOIN = 2,
    PACKET_LEAVE = 3,
    PACKET_PING = 4,
    PACKET_PONG = 5
} PacketType;

typedef struct {
    uint8_t type;
    uint16_t length;
    uint8_t *payload;
    uint8_t hmac[HMAC_SIZE];
} Packet;

typedef struct {
    uint8_t RoundKey[240];
    int Nk;
    int Nr;
} AES_ctx;

void AES_init(AES_ctx *ctx, const uint8_t *key, int keylen);
void AES_CBC_encrypt_buffer(AES_ctx *ctx, uint8_t *buf, size_t length, const uint8_t *iv);
void AES_CBC_decrypt_buffer(AES_ctx *ctx, uint8_t *buf, size_t length, const uint8_t *iv);

void SHA256(const uint8_t *data, size_t len, uint8_t *hash);
void HMAC_SHA256(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen, uint8_t *out);

void get_hwid(uint8_t *out, size_t outlen) {
    char hostname[256] = {0};
    gethostname(hostname, 256);
    uint64_t t = time(NULL);
    for (size_t i = 0; i < outlen; i++) out[i] = ((uint8_t*)hostname)[i % strlen(hostname)] ^ ((uint8_t*)&t)[i % sizeof(t)];
}

void get_mac(uint8_t *out, size_t outlen) {
    struct ifaddrs *ifaddr, *ifa;
    getifaddrs(&ifaddr);
    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_PACKET) {
            struct sockaddr_ll *s = (struct sockaddr_ll*)ifa->ifa_addr;
            for (int i = 0; i < 6 && i < outlen; i++) out[i] = s->sll_addr[i];
            break;
        }
    }
    freeifaddrs(ifaddr);
}

void derive_keys(uint8_t *aes_key, uint8_t *hmac_key) {
    uint8_t hwid[32] = {0};
    uint8_t mac[6] = {0};
    get_hwid(hwid, sizeof(hwid));
    get_mac(mac, sizeof(mac));
    for (int i = 0; i < AES_KEY_SIZE; i++) aes_key[i] = hwid[i % sizeof(hwid)] ^ mac[i % sizeof(mac)] ^ (i * 7 + 13);
    for (int i = 0; i < HMAC_SIZE; i++) hmac_key[i] = hwid[i % sizeof(hwid)] ^ mac[i % sizeof(mac)] ^ (i * 3 + 29);
}

uint8_t *serialize_packet(Packet *pkt, size_t *out_len) {
    *out_len = 1 + 2 + pkt->length + HMAC_SIZE;
    uint8_t *buf = malloc(*out_len);
    buf[0] = pkt->type;
    buf[1] = (pkt->length >> 8) & 0xFF;
    buf[2] = pkt->length & 0xFF;
    memcpy(buf + 3, pkt->payload, pkt->length);
    memcpy(buf + 3 + pkt->length, pkt->hmac, HMAC_SIZE);
    return buf;
}

Packet *deserialize_packet(const uint8_t *buf, size_t buflen) {
    if (buflen < 3 + HMAC_SIZE) return NULL;
    Packet *pkt = malloc(sizeof(Packet));
    pkt->type = buf[0];
    pkt->length = (buf[1] << 8) | buf[2];
    pkt->payload = malloc(pkt->length);
    memcpy(pkt->payload, buf + 3, pkt->length);
    memcpy(pkt->hmac, buf + 3 + pkt->length, HMAC_SIZE);
    return pkt;
}

int send_packet(int sockfd, PacketType type, const char *message, const uint8_t *aes_key, const uint8_t *hmac_key) {
    size_t msglen = strlen(message);
    if (msglen > MAX_MESSAGE_LEN) return -1;
    uint8_t *payload = malloc(msglen);
    memcpy(payload, message, msglen);
    uint8_t iv[IV_SIZE] = {0};
    AES_ctx ctx;
    AES_init(&ctx, aes_key, AES_KEY_SIZE);
    AES_CBC_encrypt_buffer(&ctx, payload, msglen, iv);
    Packet pkt = { type, (uint16_t)msglen, payload };
    HMAC_SHA256(hmac_key, HMAC_SIZE, payload, msglen, pkt.hmac);
    size_t pktlen;
    uint8_t *buf = serialize_packet(&pkt, &pktlen);
    free(payload);
    ssize_t sent = send(sockfd, buf, pktlen, 0);
    free(buf);
    return (sent == (ssize_t)pktlen) ? 0 : -1;
}

int recv_packet(int sockfd, PacketType *type, char **message, const uint8_t *aes_key, const uint8_t *hmac_key) {
    uint8_t header[3];
    ssize_t r = recv(sockfd, header, 3, MSG_WAITALL);
    if (r <= 0) return -1;
    *type = header[0];
    uint16_t len = (header[1] << 8) | header[2];
    if (len > MAX_MESSAGE_LEN) return -1;
    uint8_t *payload = malloc(len);
    r = recv(sockfd, payload, len, MSG_WAITALL);
    if (r <= 0) { free(payload); return -1; }
    uint8_t recv_hmac[HMAC_SIZE];
    r = recv(sockfd, recv_hmac, HMAC_SIZE, MSG_WAITALL);
    if (r <= 0) { free(payload); return -1; }
    uint8_t computed_hmac[HMAC_SIZE];
    HMAC_SHA256(hmac_key, HMAC_SIZE, payload, len, computed_hmac);
    if (memcmp(computed_hmac, recv_hmac, HMAC_SIZE) != 0) { free(payload); return -2; }
    uint8_t iv[IV_SIZE] = {0};
    AES_ctx ctx;
    AES_init(&ctx, aes_key, AES_KEY_SIZE);
    AES_CBC_decrypt_buffer(&ctx, payload, len, iv);
    *message = malloc(len + 1);
    memcpy(*message, payload, len);
    (*message)[len] = '\0';
    free(payload);
    return 0;
}

#endif
