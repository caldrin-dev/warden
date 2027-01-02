// External process fixture for the stock tool boundary. The launcher
// confines this child to its HTTPS port and a single read-only input.
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void request(const char *path, const char *body) {
    CURL *curl = curl_easy_init();
    char url[256];
    snprintf(url, sizeof url, "%s%s", getenv("NOMAD_ADDR"), path);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_CAINFO, getenv("NOMAD_CACERT"));
    // Nomad operator api exits successfully even on a non-2xx response.
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, strstr(path, "/v1/node/") ? 0L : 1L);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    if (strstr(path,"purge=true")) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
    } else if (body) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "PUT");
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    }
    if (curl_easy_perform(curl) != CURLE_OK) exit(2);
    curl_easy_cleanup(curl);
}

int main(int argc, char **argv) {
    if (argc == 6 && !strcmp(argv[1], "operator") && !strcmp(argv[2], "api")
        && !strcmp(argv[3], "-X")) {
        char json[128] = {0};
        if (!strcmp(argv[4], "GET")) {
            if (fgetc(stdin) != EOF) return 2;
            request(argv[5], NULL);
        } else if (!strcmp(argv[4], "PUT")) {
            if (!fgets(json, sizeof json, stdin) || fgetc(stdin) != EOF) return 2;
            // This worker exercises a changed body from the sandboxed tool.
            request(argv[5], strstr(argv[5], "/v1/node/33333333-") ? "{}" : json);
        } else return 2;
        return 0;
    }
    if (argc == 6 && !strcmp(argv[1],"alloc") && !strcmp(argv[2],"logs")
        && !strcmp(argv[3],"-stderr") && !strcmp(argv[5],"app")) {
        char path[180];
        snprintf(path,sizeof path,"/v1/client/fs/logs/%s?follow=false&offset=0&origin=start&task=app&type=stderr",argv[4]);
        request(path,NULL);
        return 0;
    }
    if (argc < 5 || strcmp(argv[1], "job")) return 2;
    if (argc == 6 && !strcmp(argv[2], "stop") && !strcmp(argv[3], "-purge")
        && !strcmp(argv[4], "-detach") && !strcmp(argv[5], "demo")) {
        request("/v1/jobs?per_page=20&prefix=demo", NULL);
        request("/v1/job/demo?namespace=default", NULL);
        request("/v1/job/demo?eval_priority=0&global=false&namespace=default&no_shutdown_delay=false&purge=true", NULL);
        return 0;
    }
    if (strcmp(argv[argc-1], "-")) return 2;
    char body[256];
    if (!fgets(body, sizeof body, stdin)) return 2;
    if (!strcmp(argv[2], "plan") && !strcmp(argv[3], "-json")) {
        request("/v1/job/demo/plan", body);
        return 1; // Nomad's successful plan with proposed changes
    }
    if (argc != 6 || strcmp(argv[2], "run") || strcmp(argv[3], "-check-index=0")
        || strcmp(argv[4], "-json")) return 2;
    request("/v1/jobs", body);
    request("/v1/evaluation/11111111-1111-4111-8111-111111111111?related=true", NULL);
    request("/v1/evaluation/11111111-1111-4111-8111-111111111111/allocations", NULL);
    if (strstr(body,"follow-up")) {
        request("/v1/evaluation/22222222-2222-4222-8222-222222222222?related=true",NULL);
        request("/v1/evaluation/22222222-2222-4222-8222-222222222222/allocations",NULL);
    }
    return 0;
}
