#ifndef RVD_LIBVIRT_XML_H
#define RVD_LIBVIRT_XML_H

/* rust/rvd-libvirt-xml: libvirt domain XML read in Rust (tracker #1037, D-MAP3). Each returns JSON, or {"error":...};
 * free the result with rvd_xml_free. NULL only when memory ran out. */

/* The typed device tree of a domain definition. */
char *rvd_xml_domain_tree(const char *xml);

/* The source files of the file-backed disks, as a JSON array of strings. */
char *rvd_xml_domain_disk_files(const char *xml);

void rvd_xml_free(char *text);

#endif
