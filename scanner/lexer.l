/* CyberLog scanner: writes one JSON object per token (JSON Lines) to stdout. */
%option noyywrap nounput noinput never-interactive nodefault
%{
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static long line = 1, col = 1, start, seq;

static int utf8_len(const unsigned char *s, int left) {
    int n = s[0] >= 0xC2 && s[0] <= 0xDF ? 2 : s[0] >= 0xE0 && s[0] <= 0xEF ? 3 :
            s[0] >= 0xF0 && s[0] <= 0xF4 ? 4 : 0;
    if (!n || n > left) return 0;
    for (int i = 1; i < n; i++) if ((s[i] & 0xC0) != 0x80) return 0;
    if ((s[0] == 0xE0 && s[1] < 0xA0) || (s[0] == 0xED && s[1] > 0x9F) ||
        (s[0] == 0xF0 && s[1] < 0x90) || (s[0] == 0xF4 && s[1] > 0x8F)) return 0;
    return n;
}
static void emit(const char *type, const char *text, int len) {
    const unsigned char *s = (const unsigned char *)text;
    printf("{\"seq\":%ld,\"type\":\"%s\",\"line\":%ld,\"column\":%ld,\"lexeme\":\"", ++seq, type, line, start);
    for (int i = 0; i < len;) {
        int n = utf8_len(s + i, len - i);
        if (n) { fwrite(s + i, 1, (size_t)n, stdout); i += n; continue; }
        unsigned char c = s[i++];
        if (c == '"' || c == '\\') printf("\\%c", c);
        else if (c < 0x20 || c >= 0x7F) printf("\\u%04x", c);
        else putchar(c);
    }
    puts("\"}");
}
#define YY_USER_ACTION start = col; col += yyleng;   /* columns are byte positions */
#define T(t) emit(#t, yytext, (int)yyleng)
#define REWIND do { col = start; yyless(0); BEGIN(INITIAL); } while (0)
%}

%x REQ STATUS PORT USER

D       [0-9]
OCT     (25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])
IP      ({OCT}\.){3}{OCT}
MON     (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)
ID      [A-Za-z_][A-Za-z0-9_.\-]*
METHOD  (GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)

%%
<*>\r?\n                        { line++; col = 1; BEGIN(INITIAL); }
[ \t\r]+                        { }

"["{D}{2}"/"{MON}"/"{D}{4}(":"{D}{2}){3}" "[+-]{D}{4}"]"              { T(TIMESTAMP); }
{D}{4}-{D}{2}-{D}{2}[T ]{D}{2}:{D}{2}:{D}{2}([.,]{D}+)?(Z|[+-]{D}{2}:?{D}{2})?  { T(TIMESTAMP); }
{MON}" "+{D}{1,2}" "{D}{2}:{D}{2}:{D}{2}                             { T(TIMESTAMP); }

{IP}                            { T(IPV4); }
{D}+(\.{D}+){3,}                { T(UNKNOWN); }
DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL    { T(SEVERITY); }

\"/{METHOD}" "                  { T(PUNCTUATION); BEGIN(REQ); }
{METHOD}                        { T(HTTP_METHOD); }
<REQ>{METHOD}                   { T(HTTP_METHOD); }
<REQ>"HTTP/"{D}(\.{D})?         { T(PROTOCOL); }
<REQ>[^ "\r\n]+                 { T(REQUEST_PATH); }
<REQ>" "+                       { }
<REQ>\"                         { T(PUNCTUATION); BEGIN(STATUS); }
<REQ>\r                         { }
<STATUS>" "+                    { }
<STATUS>[1-5]{D}{2}/[ \r\n]     { T(HTTP_STATUS); BEGIN(INITIAL); }
<STATUS>.                       { REWIND; }

"Failed password"|"Accepted password"|"Accepted publickey"|"authentication failure"  { T(EVENT); }
("Failed password"|"Accepted password"|"Accepted publickey")" for"/" "  { T(EVENT); BEGIN(USER); }
"Invalid user"/" "              { T(EVENT); BEGIN(USER); }
"user"/"="                      { T(KEY); BEGIN(USER); }
<USER>" "+                      { }
<USER>"invalid user"|"illegal user"   { T(EVENT); }
<USER>"="                       { T(PUNCTUATION); }
<USER>{ID}                      { T(USER_ID); BEGIN(INITIAL); }
<USER>.                         { REWIND; }

"port"/" "+{D}                  { T(KEY); BEGIN(PORT); }
("port"|"dst_port"|"DPT"|"SPT")/"="{D}   { T(KEY); BEGIN(PORT); }
<PORT>" "+                      { }
<PORT>"="                       { T(PUNCTUATION); }
<PORT>{D}+                      { if (strtol(yytext, NULL, 10) <= 65535) T(PORT); else T(UNKNOWN); BEGIN(INITIAL); }
<PORT>.                         { REWIND; }

https?":"\/\/[^ \t\r\n"]+       { T(URL); }
"/"[^ \t\r\n"]*                 { T(REQUEST_PATH); }
\"(\\.|[^"\\\r\n])*\"           { T(QUOTED_STRING); }
\"(\\.|[^"\\\r\n])*\\?          { T(UNKNOWN); }
{ID}/"="                        { T(KEY); }
{D}+(\.{D}+)?                   { T(NUMBER); }
{ID}                            { T(WORD); }
[\[\](){}:;,=\-.|<>#@!?*+&%$'^~`]   { T(PUNCTUATION); }
.                               { T(UNKNOWN); }
%%

int main(int argc, char **argv) {
    if (argc != 2) { fputs("usage: cyberlex FILE\n", stderr); return 2; }
    yyin = fopen(argv[1], "rb");
    if (!yyin) { fputs("cyberlex: cannot open input\n", stderr); return 2; }
    yylex();
    int failed = ferror(yyin) || fflush(stdout) || ferror(stdout);
    fclose(yyin);
    yylex_destroy();
    return failed ? 2 : 0;
}
