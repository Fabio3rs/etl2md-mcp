extern "C" __declspec(noinline) int etl2md_profile_fixture(int input) {
    return input * ETL2MD_FIXTURE_FACTOR + 3;
}

extern "C" int fixture_entry() { return etl2md_profile_fixture(2); }
