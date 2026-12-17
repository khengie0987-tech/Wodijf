-- Luraph v14.7 anti-tamper contracts / reference helper.
--
-- Build tooling reads PROTECTED_BUILTINS from this file (together with the
-- generated at_meta/at_cases/at_errors tables) and compiles the checks into a
-- per-build encoded guard injected inside blob1.  This module is therefore
-- not emitted verbatim as a visible prelude in protected artifacts.
--
-- The metadata contracts are captured from a clean Luau runtime; the identity
-- field is filled in at run time because function objects cannot be
-- serialized.  The reference contract is intentionally strict: a hooked or
-- replaced builtin (different source/name/arity/vararg shape) fails the
-- check and triggers the VM poison path.  `load` is omitted because the
-- bundled Luau runtime exposes only `loadstring`; a nil contract cannot be
-- validated by the reference metadata path.

local PROTECTED_BUILTINS = {
    getmetatable, setmetatable, tonumber, tostring, rawset, rawget, select,
    xpcall, assert, error, pcall, type, next, getfenv, setfenv, typeof,

    string.gmatch, string.format, string.match, string.find,
    string.char, string.byte, string.gsub, string.sub, string.rep,
    string.unpack, string.pack,

    table.concat, table.insert,

    coroutine.isyieldable, coroutine.running, coroutine.create,
    coroutine.status, coroutine.yield, coroutine.close,

    debug.info, debug.traceback,
}

local function punish_vm(vm, limit)
    limit = limit or 1610625064

    local state = 0
    for i = 0, limit do
        state = bit32.bxor(state, i)
    end

    if type(vm) == "table" and type(vm.dispatch) == "table" then
        vm.dispatch[vm.poison_slot] = {}
    end
end

local function expect_native_setfenv_failure(target)
    local ok, message = pcall(setfenv, target, {})
    if ok then
        return false
    end

    return message == "'setfenv' cannot change environment of given object"
end

local function validate_native_metadata(target, expected)
    if type(target) ~= "function" then
        return false
    end
    if type(expected) ~= "table" then
        return false
    end

    local source, line, name, arity, is_vararg, identity =
        debug.info(target, "slnaf")

    if source ~= expected.source then
        return false
    end
    if line ~= -1 then
        return false
    end
    if name ~= expected.name then
        return false
    end
    if arity ~= expected.arity then
        return false
    end
    if is_vararg ~= expected.is_vararg then
        return false
    end
    if identity ~= target then
        return false
    end

    return true
end

local function validate_invalid_stack_levels()
    if type(getfenv) ~= "function" or type(setfenv) ~= "function" then
        return false
    end

    local function handler(err)
        return err
    end

    local ok_getfenv = xpcall(getfenv, handler, -7106)
    if ok_getfenv then
        return false
    end

    local ok_setfenv = xpcall(setfenv, handler, -15302)
    if ok_setfenv then
        return false
    end

    return true
end

local function validate_malformed_error_semantics(test_cases)
    for _, case in ipairs(test_cases) do
        local observed = case.run()
        if not case.matches_luau_contract(observed) then
            return false
        end
    end

    return true
end

local function run_outer_antitamper(vm, metadata_contracts, error_cases, punish_limit)
    if type(debug) ~= "table" or type(debug.info) ~= "function" then
        error("The debug library is required on Luau platforms. Please open a support ticket.")
    end

    for index, target in ipairs(PROTECTED_BUILTINS) do
        if not expect_native_setfenv_failure(target) then
            punish_vm(vm, punish_limit)
            return false
        end

        if not validate_native_metadata(target, type(metadata_contracts) == "table" and metadata_contracts[index] or nil) then
            punish_vm(vm, punish_limit)
            return false
        end
    end

    if not validate_invalid_stack_levels() then
        punish_vm(vm, punish_limit)
        return false
    end

    if not validate_malformed_error_semantics(error_cases) then
        punish_vm(vm, punish_limit)
        return false
    end

    return true
end

local function build_contracts(meta)
    if type(meta) ~= "table" then
        return nil
    end

    local out = {}
    for index, target in ipairs(PROTECTED_BUILTINS) do
        local expected = meta[index]
        if type(expected) ~= "table" then
            return nil
        end
        out[index] = {
            source = expected.source,
            line = expected.line,
            name = expected.name,
            arity = expected.arity,
            is_vararg = expected.is_vararg,
            identity = target,
        }
    end
    return out
end


local function inner_payload_entry()
    if type(getgenv) ~= "function" then
        return
    end
    local genv = getgenv()

    if type(genv) ~= "table" then
        return
    end

    if genv.moonlighthub_egg_v8 then
        return
    end

    genv.moonlighthub_egg_v1 = true
end

return {
    PROTECTED_BUILTINS = PROTECTED_BUILTINS,
    build_contracts = build_contracts,
    run_outer_antitamper = run_outer_antitamper,
    inner_payload_entry = inner_payload_entry,
}
