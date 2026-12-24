-- PLAYX GHANA real-wallet game ledger
-- Apply in Supabase SQL Editor. Existing ZENPAY deposit function is unchanged.
CREATE OR REPLACE FUNCTION public.playx_apply_real_wallet_transaction(
  p_user_id uuid,
  p_amount numeric,
  p_transaction_type text,
  p_externalref text
)
RETURNS numeric
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_balance numeric(12,2);
  v_inserted_id uuid;
  v_existing record;
  v_role text;
BEGIN
  v_role := current_setting('request.jwt.claim.role', true);
  IF v_role IS DISTINCT FROM 'service_role' THEN
    RAISE EXCEPTION 'Not authorized';
  END IF;

  IF p_user_id IS NULL
     OR p_amount IS NULL
     OR p_amount <= 0
     OR p_amount > 100000
     OR p_transaction_type NOT IN ('game_debit', 'game_credit')
     OR p_externalref IS NULL
     OR length(trim(p_externalref)) < 8
     OR length(p_externalref) > 120 THEN
    RAISE EXCEPTION 'Invalid wallet transaction';
  END IF;

  INSERT INTO public.playx_real_wallets (user_id)
  SELECT p_user_id
  WHERE p_transaction_type = 'game_credit'
  ON CONFLICT (user_id) DO NOTHING;

  INSERT INTO public.playx_real_wallet_transactions
    (user_id, externalref, amount, transaction_type)
  VALUES
    (p_user_id, p_externalref, round(p_amount, 2), p_transaction_type)
  ON CONFLICT (externalref) DO NOTHING
  RETURNING id INTO v_inserted_id;

  IF v_inserted_id IS NULL THEN
    SELECT user_id, amount, transaction_type
      INTO v_existing
    FROM public.playx_real_wallet_transactions
    WHERE externalref = p_externalref;

    IF v_existing.user_id IS DISTINCT FROM p_user_id
       OR v_existing.amount IS DISTINCT FROM round(p_amount, 2)
       OR v_existing.transaction_type IS DISTINCT FROM p_transaction_type THEN
      RAISE EXCEPTION 'Transaction reference conflict';
    END IF;

    SELECT balance INTO v_balance
    FROM public.playx_real_wallets
    WHERE user_id = p_user_id;
    RETURN COALESCE(v_balance, 0);
  END IF;

  UPDATE public.playx_real_wallets
  SET balance = balance +
      CASE WHEN p_transaction_type = 'game_debit'
           THEN -round(p_amount, 2)
           ELSE round(p_amount, 2)
      END,
      updated_at = NOW()
  WHERE user_id = p_user_id
    AND (p_transaction_type = 'game_credit' OR balance >= round(p_amount, 2))
  RETURNING balance INTO v_balance;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Insufficient balance or wallet not found';
  END IF;

  RETURN v_balance;
END;
$$;

REVOKE ALL ON FUNCTION public.playx_apply_real_wallet_transaction(uuid, numeric, text, text)
FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.playx_apply_real_wallet_transaction(uuid, numeric, text, text)
TO service_role;
