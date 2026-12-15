add_library(exeharbor_ai_agent OBJECT
    aiprofile.cpp
    aiprofile.h
    model_client.cpp
    model_client.h
    trial_decision.cpp
    trialrules.cpp
    trialrules.h
    recipe.cpp
    recipe.h
    task_session.h
    task_session.cpp
    task_trial_loop.cpp
    taskstream.h
    replay.cpp
    replay.h
)
target_link_libraries(exeharbor_ai_agent PUBLIC exeharbor_module_headers)
