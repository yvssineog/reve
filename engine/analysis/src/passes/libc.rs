use reve_model::{CallingConvention, Parameter, ParameterList};

pub(super) struct LibcSignatures;

impl LibcSignatures {
    pub(super) fn lookup(
        name: &str,
        is_thunk: bool,
    ) -> Option<(&'static str, Option<CallingConvention>, ParameterList)> {
        let (return_type, convention, parameters) = Self::entry(name, is_thunk)?;
        let convention = (convention == "__stdcall").then_some(CallingConvention::Stdcall);
        Some((return_type, convention, Self::parameters(parameters)))
    }

    /// The table spells a list as `type name` items, a trailing `...` for varargs, or `void`.
    fn parameters(list: &str) -> ParameterList {
        let mut parameters = ParameterList::default();
        for item in list.split(", ") {
            if item == "..." {
                parameters.varargs = true;
            } else if let Some((ty, name)) = item.rsplit_once(' ') {
                parameters.items.push(Parameter {
                    ty: ty.to_owned(),
                    name: name.to_owned(),
                });
            }
        }
        parameters
    }

    fn entry(name: &str, is_thunk: bool) -> Option<(&'static str, &'static str, &'static str)> {
        if !is_thunk {
            return match name {
                "_init" => Some(("int", "__stdcall", "EVP_PKEY_CTX * ctx")),
                _ => None,
            };
        }
        match name {
            "getchar" => Some(("int", "", "void")),
            "getc" | "fgetc" | "ferror" | "feof" | "fileno" => Some(("int", "", "FILE * __stream")),
            "clearerr" => Some(("void", "", "FILE * __stream")),
            "isalnum" | "isalpha" | "isdigit" | "isxdigit" | "isspace" | "isprint" | "islower"
            | "isupper" | "tolower" | "toupper" => Some(("int", "", "int param_1")),
            "log" | "sqrt" | "round" | "floor" | "ceil" | "fabs" | "sin" | "cos" | "exp" => {
                Some(("double", "", "double __x"))
            }
            "pow" => Some(("double", "", "double __x, double __y")),
            "ldexp" => Some(("double", "", "double __x, int __exponent")),
            "opendir" => Some(("DIR *", "", "char * __name")),
            "readdir" => Some(("dirent *", "", "DIR * __dirp")),
            "closedir" => Some(("int", "", "DIR * __dirp")),
            "__ctype_b_loc" => Some(("ushort * *", "", "void")),
            "getcwd" => Some(("char *", "", "char * __buf, size_t __size")),
            "__xstat" => Some(("int", "", "int __ver, char * __filename, stat * __stat_buf")),
            "signal" => Some(("__sighandler_t", "", "int __sig, __sighandler_t __handler")),
            "printf" => Some(("int", "", "char * __format, ...")),
            "fprintf" => Some(("int", "", "FILE * __stream, char * __format, ...")),
            "sprintf" => Some(("int", "", "char * __s, char * __format, ...")),
            "snprintf" => Some((
                "int",
                "",
                "char * __s, size_t __maxlen, char * __format, ...",
            )),
            "vfprintf" => Some((
                "int",
                "",
                "FILE * __s, char * __format, __gnuc_va_list __arg",
            )),
            "vsprintf" => Some((
                "int",
                "",
                "char * __s, char * __format, __gnuc_va_list __arg",
            )),
            "vsnprintf" => Some((
                "int",
                "",
                "char * __s, size_t __maxlen, char * __format, __gnuc_va_list __arg",
            )),
            "sscanf" => Some(("int", "", "char * __s, char * __format, ...")),
            "strlen" => Some(("size_t", "", "char * __s")),
            "strcmp" => Some(("int", "", "char * __s1, char * __s2")),
            "strncmp" => Some(("int", "", "char * __s1, char * __s2, size_t __n")),
            "strchr" | "strrchr" => Some(("char *", "", "char * __s, int __c")),
            "strstr" => Some(("char *", "", "char * __haystack, char * __needle")),
            "strcpy" | "strcat" => Some(("char *", "", "char * __dest, char * __src")),
            "strncpy" => Some(("char *", "", "char * __dest, char * __src, size_t __n")),
            "memcpy" | "memmove" => Some(("void *", "", "void * __dest, void * __src, size_t __n")),
            "memset" | "memchr" => Some(("void *", "", "void * __s, int __c, size_t __n")),
            "memcmp" => Some(("int", "", "void * __s1, void * __s2, size_t __n")),
            "malloc" => Some(("void *", "", "size_t __size")),
            "calloc" => Some(("void *", "", "size_t __nmemb, size_t __size")),
            "realloc" => Some(("void *", "", "void * __ptr, size_t __size")),
            "free" => Some(("void", "", "void * __ptr")),
            "fopen" => Some(("FILE *", "", "char * __filename, char * __modes")),
            "fclose" | "fflush" => Some(("int", "", "FILE * __stream")),
            "fread" => Some((
                "size_t",
                "",
                "void * __ptr, size_t __size, size_t __n, FILE * __stream",
            )),
            "fwrite" => Some((
                "size_t",
                "",
                "void * __ptr, size_t __size, size_t __n, FILE * __s",
            )),
            "ftell" => Some(("long", "", "FILE * __stream")),
            "fseek" => Some(("int", "", "FILE * __stream, long __off, int __whence")),
            "fgets" => Some(("char *", "", "char * __s, int __n, FILE * __stream")),
            "fputs" => Some(("int", "", "char * __s, FILE * __stream")),
            "fputc" => Some(("int", "", "int __c, FILE * __stream")),
            "puts" => Some(("int", "", "char * __s")),
            "putchar" => Some(("int", "", "int __c")),
            "exit" | "_exit" => Some(("void", "", "int __status")),
            "abort" | "__stack_chk_fail" => Some(("void", "", "void")),
            "__errno_location" => Some(("int *", "", "void")),
            "strerror" => Some(("char *", "", "int __errnum")),
            "perror" => Some(("void", "", "char * __s")),
            "getenv" => Some(("char *", "", "char * __name")),
            "atoi" => Some(("int", "", "char * __nptr")),
            "atol" => Some(("long", "", "char * __nptr")),
            "strtol" => Some(("long", "", "char * __nptr, char * * __endptr, int __base")),
            "strtoul" => Some(("ulong", "", "char * __nptr, char * * __endptr, int __base")),
            "strtod" => Some(("double", "", "char * __nptr, char * * __endptr")),
            "qsort" => Some((
                "void",
                "",
                "void * __base, size_t __nmemb, size_t __size, __compar_fn_t __compar",
            )),
            "__assert_fail" => Some((
                "void",
                "",
                "char * __assertion, char * __file, uint __line, char * __function",
            )),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[(&str, &str)], varargs: bool) -> ParameterList {
        ParameterList {
            items: items
                .iter()
                .map(|&(ty, name)| Parameter {
                    ty: ty.into(),
                    name: name.into(),
                })
                .collect(),
            varargs,
        }
    }

    #[test]
    fn table_lists_convert_to_typed_parameters() {
        assert_eq!(
            LibcSignatures::lookup("printf", true),
            Some(("int", None, list(&[("char *", "__format")], true)))
        );
        assert_eq!(
            LibcSignatures::lookup("getchar", true),
            Some(("int", None, ParameterList::default()))
        );
        assert_eq!(
            LibcSignatures::lookup("strtol", true),
            Some((
                "long",
                None,
                list(
                    &[
                        ("char *", "__nptr"),
                        ("char * *", "__endptr"),
                        ("int", "__base")
                    ],
                    false
                )
            ))
        );
        assert_eq!(
            LibcSignatures::lookup("_init", false),
            Some((
                "int",
                Some(CallingConvention::Stdcall),
                list(&[("EVP_PKEY_CTX *", "ctx")], false)
            ))
        );
        assert_eq!(LibcSignatures::lookup("printf", false), None);
    }
}
