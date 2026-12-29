/* ARM Thumb test binary: tables of code pointers with bit 0 set.
 * See README.md for how it is built. */

int conn_open(int x)  { return x + 1; }
int conn_close(int x) { return x - 1; }
int conn_send(int x)  { return x * 3; }

int (*const conn_vtable[])(int) = { conn_open, conn_close, conn_send, 0 };

/* A data pointer that is odd too, but not a code pointer. */
__attribute__((aligned(4))) const char text[] = "xodd";
const char *const odd_text = text + 1;

void _start(void)
{
    volatile int result = conn_vtable[0](1) + odd_text[0];
    (void)result;
    for (;;) { }
}
