#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    int value = 100;
    int *pointer = &value;

    printf("变量地址：%p\n", (void *)pointer);
    printf("修改前：%d\n", value);

    *pointer = argc > 1 ? atoi(argv[1]) : 200;

    printf("修改后：%d\n", value);
    return 0;
}
