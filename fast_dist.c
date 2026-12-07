/*
 * fast_dist.c - word-level Levenshtein distance over int32 token-ID sequences.
 *
 * Build:
 *   gcc -O3 -shared -fPIC -o fast_dist.so fast_dist.c
 *
 * Exposed symbols:
 *   int  word_levenshtein(const int32_t *a, int len_a, const int32_t *b, int len_b);
 *   void batch_word_levenshtein(const int32_t *query, int q_len, const int32_t *flat_targets,
 *                               const int *offsets, const int *lengths, int num_targets,
 *                               int *out_dists);
 *
 * Memory: O(min(len_a, len_b)) using a single rolling 1-D DP row (stack buffer for short rows,
 * heap fallback for long ones). Common prefix/suffix are trimmed first, which makes near-identical
 * sequences (the typical case in the m-VP tree) almost free.
 *
 * Return value of word_levenshtein is the edit distance (>= 0), or -1 if a heap allocation failed.
 * batch_word_levenshtein stores -1 in out_dists[i] for a target whose computation failed.
 */
#include <stdint.h>
#include <stdlib.h>

#define FAST_DIST_STACK_ROW 2048

int word_levenshtein(const int32_t *a, int len_a, const int32_t *b, int len_b)
{
    const int32_t *tmp_p;
    int tmp_n;
    int32_t stack_row[FAST_DIST_STACK_ROW];
    int32_t *row;
    int i, j;

    if (len_a < 0) len_a = 0;
    if (len_b < 0) len_b = 0;

    /* keep `b` as the shorter sequence: the DP row has len_b + 1 cells */
    if (len_a < len_b) {
        tmp_p = a; a = b; b = tmp_p;
        tmp_n = len_a; len_a = len_b; len_b = tmp_n;
    }

    /* strip common prefix / suffix (does not change the distance) */
    while (len_b > 0 && a[0] == b[0]) {
        a++; b++; len_a--; len_b--;
    }
    while (len_b > 0 && a[len_a - 1] == b[len_b - 1]) {
        len_a--; len_b--;
    }
    if (len_b == 0)
        return len_a;

    if (len_b + 1 <= FAST_DIST_STACK_ROW) {
        row = stack_row;
    } else {
        row = (int32_t *)malloc((size_t)(len_b + 1) * sizeof(int32_t));
        if (row == NULL)
            return -1;
    }

    for (j = 0; j <= len_b; j++)
        row[j] = j;

    for (i = 1; i <= len_a; i++) {
        int32_t diag = row[0];            /* D[i-1][j-1] */
        int32_t ai = a[i - 1];
        row[0] = i;
        for (j = 1; j <= len_b; j++) {
            int32_t up = row[j];          /* D[i-1][j]   */
            int32_t left = row[j - 1];    /* D[i][j-1]   */
            int32_t best = diag + (ai != b[j - 1]);
            if (up + 1 < best)   best = up + 1;
            if (left + 1 < best) best = left + 1;
            row[j] = best;
            diag = up;
        }
    }

    {
        int result = row[len_b];
        if (row != stack_row)
            free(row);
        return result;
    }
}

void batch_word_levenshtein(const int32_t *query, int q_len,
                            const int32_t *flat_targets, const int *offsets,
                            const int *lengths, int num_targets, int *out_dists)
{
    int t;
    for (t = 0; t < num_targets; t++) {
        out_dists[t] = word_levenshtein(query, q_len, flat_targets + offsets[t], lengths[t]);
    }
}
