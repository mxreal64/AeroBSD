#pragma once
#include <aero/types.h>

// kmalloc.h
void *kmalloc(usize size);
void  kfree(void *ptr);
void  kmalloc_init();
