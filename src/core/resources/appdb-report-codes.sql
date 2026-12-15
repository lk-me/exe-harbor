SELECT source_url,
  CASE lower(trim(installs))
    WHEN 'yes' THEN 'appdb_install_yes'
    WHEN 'no' THEN 'appdb_install_no'
    WHEN 'no, but has workaround' THEN 'appdb_install_workaround'
    WHEN 'n/a' THEN 'appdb_install_na'
    ELSE 'appdb_install_unknown'
  END AS install_code,
  CASE lower(trim(runs))
    WHEN 'yes' THEN 'appdb_run_yes'
    WHEN 'no' THEN 'appdb_run_no'
    WHEN 'no, but has workaround' THEN 'appdb_run_workaround'
    WHEN 'n/a' THEN 'appdb_run_na'
    ELSE 'appdb_run_unknown'
  END AS run_code,
  CASE lower(trim(used_workaround))
    WHEN 'yes' THEN 'appdb_workaround_used'
    WHEN 'no' THEN 'appdb_workaround_not_reported_used'
    ELSE 'appdb_workaround_unknown'
  END AS workaround_code
FROM report_fields
