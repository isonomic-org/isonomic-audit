// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 3 of crates/lint/src/sol/high/arbitrary_send_erc20.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
fn interface_has_function(
    gcx: Gcx<'_>,
    cid: ContractId,
    signature: &str,
    params: &[&str],
    returns: &[&str],
) -> bool {
    gcx.interface_functions(cid).all().iter().any(|function| {
        let f = gcx.hir.function(function.id);
        gcx.item_signature(function.id.into()) == signature
            && f.parameters.len() == params.len()
            && f.returns.len() == returns.len()
            && f.parameters.iter().zip(params).all(|(id, abi)| is_elementary(&gcx.hir, *id, abi))
            && f.returns.iter().zip(returns).all(|(id, abi)| is_elementary(&gcx.hir, *id, abi))
    })
}

/// 4-arg `safeTransferFrom(token, address, address, uint256)` where `token` is `address` (Solady)
/// or an ERC20 contract type (OpenZeppelin `SafeERC20`); ERC721/1155 helpers are excluded since
/// their `transferFrom` has no return value.
fn library_has_safe_transfer_from(gcx: Gcx<'_>, cid: ContractId) -> bool {
    let hir = &gcx.hir;
    hir.contract(cid).functions().any(|fid| {
        let f = hir.function(fid);
        let [token, from, to, amount] = f.parameters else { return false };
        let token_ok = match hir.variable(*token).ty.kind {
            TypeKind::Custom(ItemId::Contract(token_cid)) => has_transfer_from(gcx, token_cid),
            _ => is_address_type(hir, *token),
        };
        f.name.is_some_and(|n| n.name.as_str() == "safeTransferFrom")
            && token_ok
            && is_address_type(hir, *from)
            && is_address_type(hir, *to)
            && is_elementary(hir, *amount, "uint256")
    })
}
