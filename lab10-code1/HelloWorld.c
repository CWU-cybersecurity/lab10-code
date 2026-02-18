#include <linux/module.h>
#include <linux/printk.h>

static int __init hello_init(void) {
    pr_info("Hello World!\n");
    
    return 0;
}

static void __exit hello_exit(void) {
    pr_info("Cleaning up module\n");
}

module_init(hello_init);
module_exit(hello_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Jay");
MODULE_DESCRIPTION("Test");