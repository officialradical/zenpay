-- Atomic game settlement wrapper. Requires the service-role-only
-- playx_apply_real_wallet_transaction function to be installed first.
CREATE OR REPLACE FUNCTION public.playx_settle_real_game(
  p_user_id uuid,
  p_stake numeric,
  p_payout numeric,
  p_debit_reference text,
  p_credit_reference text
)
RETURNS numeric
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_balance numeric(12,2);
BEGIN
  IF current_setting('request.jwt.claim.role', true) IS DISTINCT FROM 'service_role' THEN
    RAISE EXCEPTION 'Not authorized';
  END IF;

  IF p_stake IS NULL OR p_stake <= 0 OR p_stake > 10000
     OR p_payout IS NULL OR p_payout < 0 OR p_payout > 20000
     OR p_debit_reference IS NULL OR p_credit_reference IS NULL
     OR p_debit_reference = p_credit_reference THEN
    RAISE EXCEPTION 'Invalid game settlement';
  END IF;

  v_balance := public.playx_apply_real_wallet_transaction(
    p_user_id, p_stake, 'game_debit', p_debit_reference
  );

  IF p_payout > 0 THEN
    v_balance := public.playx_apply_real_wallet_transaction(
      p_user_id, p_payout, 'game_credit', p_credit_reference
    );
  END IF;

  RETURN v_balance;
END;
$$;

REVOKE ALL ON FUNCTION public.playx_settle_real_game(uuid, numeric, numeric, text, text)
FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.playx_settle_real_game(uuid, numeric, numeric, text, text)
TO service_role;
