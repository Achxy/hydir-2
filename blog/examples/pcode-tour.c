/* pcode-tour.c - C half of the Ghidra P-code tour fixture.
 * Build commands are in the header of pcode-tour.s. */

struct item { int id; int weight; long tag; };

long tour_first(void);   /* defined in pcode-tour.s, opaque to the compiler */
long tour_second(void);

long tour_sum_weights(const struct item *items, long n) {
    long total = 0;
    for (long i = 0; i < n; i++)
        total += items[i].weight;
    return total;
}

long tour_pick(long condition) {
    long x;
    if (condition)
        x = tour_first();
    else
        x = tour_second();
    return x + 1;
}

long tour_counter;

long tour_bump(long *slot) {
    tour_counter = 1;
    *slot = 2;            /* may alias tour_counter */
    return tour_counter;
}
