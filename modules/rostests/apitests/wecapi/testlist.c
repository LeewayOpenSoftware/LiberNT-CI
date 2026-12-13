#define STANDALONE
#include <apitest.h>

extern void func_Subscription(void);

const struct test winetest_testlist[] =
{
    { "Subscription", func_Subscription },
    { 0, 0 }
};
