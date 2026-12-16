add_library(exeharbor_knowledge_engine OBJECT
    appdb.cpp
    appdb.h
    appdbsync.cpp
    appdbsync.h
    attempts.cpp
    attempts.h
    diagnostics.cpp
    remote.cpp
    remote.h
)
target_link_libraries(exeharbor_knowledge_engine PUBLIC exeharbor_module_headers PRIVATE LibXml2::LibXml2 ZLIB::ZLIB)
