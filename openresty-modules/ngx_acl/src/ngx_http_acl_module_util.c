#include <ngx_http_acl_module_util.h>
#include <ngx_http_acl_module_mem_pool.h>
#include <ngx_http_acl_module_core.h>

extern ngx_module_t ngx_http_acl_module;

extern void ngx_http_acl_handler_cleanup(void *data);
static void free_acl_rule(acl_rule_t * acl_rule);
ngx_int_t parse_comparative_expression(mem_pool_t * pool, char * exp_str, comparative_expression_t * exp_node, ngx_log_t * log);


/*---------------------------- Definition of global variables ---------------------------------*/
static char field_str[FIELD_COUNT][20] = {"Cookie", "Geo", "IP", "Referer", "RequestMethod", "URI Path", "URI Query String", "UserAgent", "Header", "Request Frequency", "AS Num", "Response Frequency", "Burst Frequency"};
static char operator_str[OPERATOR_COUNT][20] = {"equals", "contains", "is in", "does not equals", "does not contain", "is not in", ">", ">=", "<", "<=", "==", "regex"};

/*---------------------------- Definition of functions ---------------------------------------*/

void free_acl_rule(acl_rule_t * acl_rule)
{
    if (acl_rule == NULL)
        return;
    
    for (int i = 0 ; i < acl_rule->acl_rule_node_list_count ; i ++) {
        if (acl_rule->acl_rule_node_list[i].type == ACL_RULE_TOKEN_NODE && acl_rule->acl_rule_node_list[i].exp_node != NULL) {
            if (acl_rule->acl_rule_node_list[i].exp_node->exp_str) {
                mem_pool_free(&acl_rule->pool, acl_rule->acl_rule_node_list[i].exp_node->exp_str);
            }
            if (acl_rule->acl_rule_node_list[i].exp_node->name_str) {
                mem_pool_free(&acl_rule->pool, acl_rule->acl_rule_node_list[i].exp_node->name_str);
            }
            mem_pool_free(&acl_rule->pool, acl_rule->acl_rule_node_list[i].exp_node);
        }
    }
    
    mem_pool_free(&acl_rule->pool, acl_rule->acl_rule_node_list);
}

ngx_int_t parse_comparative_expression(mem_pool_t *pool, char * exp_str, comparative_expression_t * exp_node, ngx_log_t * log) {
    if (pool == NULL || exp_str == NULL || exp_node == NULL || log == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }
    //parse : ["Geo","-", "is in","Asia, China, Guangdong"]
    //parse : ["Header","Content-Type","is in","aaa, bbb, ccc"] 

    int i;
    char delim[] = "\",";
    char *token = NULL;
    char *temp_pointer = NULL;

    field_e filed_type = Field_Unknown;
    operator_e operator_type = Operator_Unknown;
    char * value = NULL;
    char * name = NULL;
    char * temp = NULL;
    
    token = ngx_strstr(exp_str, delim); // ","is in","Asia, China, Guangdong"]
    if (token == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to get field from exp string.");
        goto fail_parse_comparative_expression;
    } else {
        int length = token - exp_str;
        temp = mem_pool_calloc(pool, length + 1);
        if (temp == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to aclloc temp string.");
            goto fail_parse_comparative_expression;
        }

        ngx_cpystrn((u_char*)temp, (u_char*)exp_str, length + 1);
        ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : Field is '%s'", temp + 2);
        
        for (i = 0 ; i < FIELD_COUNT ; i ++) {
            ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : current Field is '%s', and original field is '%s'", temp + 2, field_str[i]);
            if (ngx_strncmp(temp + 2, field_str[i], ngx_strlen(field_str[i])) == 0) {
                filed_type = i;
                ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl: found field %d", i);
                break;
            }
        }
        if (filed_type == Field_Unknown) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to get correct field from exp string.");
            goto fail_parse_comparative_expression;
        }
    }
    token += ngx_strlen(delim); // "Content-Type","is in","aaa, bbb, ccc"]

    temp_pointer = ngx_strstr(token, delim); // ","is in","aaa, bbb, ccc"]
    if (temp_pointer == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to get name from exp string.");
        goto fail_parse_comparative_expression;
    } else {
        int length = temp_pointer - token;
        if (length < 1) {
            /* name[length - 1] below would write before the buffer. */
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Empty name in exp string.");
            goto fail_parse_comparative_expression;
        }
        name = mem_pool_calloc(pool, length);
        if (name == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "Failed to alloc name.");
            goto fail_parse_comparative_expression;
        }
        name[0] = '\0';
        ngx_cpystrn((u_char*)name, (u_char*)(token + 1), length);
        name[length - 1] = '\0';
        
        ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : Name is '%s'", name);

    }
    temp_pointer += ngx_strlen(delim); // "is in","aaa, bbb, ccc"]
    token = temp_pointer + 1; // is in","aaa, bbb, ccc"]

    temp_pointer = ngx_strstr(token, delim); // ","aaa, bbb, ccc"]
    if (temp_pointer == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to get operator from exp string.");
        goto fail_parse_comparative_expression;
    } else {
        char temp[1024];
        int length = temp_pointer - token;
        if (length < 0 || length >= (int) sizeof(temp)) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Operator field too long in exp string.");
            goto fail_parse_comparative_expression;
        }
        ngx_cpystrn((u_char*)temp, (u_char*)token, length + 1);

        ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : Operator is '%s'", temp);
        for (i = 0 ; i < OPERATOR_COUNT ; i ++) {
            if (ngx_strncmp(temp, operator_str[i], ngx_strlen(temp)) == 0) {
                operator_type = i;
                break;
            }
        }
        /* Burst Frequency carries no operator ("-"): the node is true when
         * the request exceeds the limit. */
        if (filed_type == Field_Burst_Frequency && length == 1 && temp[0] == '-') {
            operator_type = Operator_bigger;
        }
        if (operator_type == Operator_Unknown) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to get correct operator from exp string.");
            goto fail_parse_comparative_expression;
        }
    }
    temp_pointer += ngx_strlen(delim); // "Asia, China, Guangdong"]
    token = temp_pointer + 1; // Asia, China, Guangdong"]

    if (token == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to get value from exp string.");
        goto fail_parse_comparative_expression;
    } else {
        int length = ngx_strlen(token) - 2;
        if (length < 0) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Truncated value in exp string.");
            goto fail_parse_comparative_expression;
        }
        value = mem_pool_calloc(pool, length + 1);
        if (value == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to alloc value.");
            goto fail_parse_comparative_expression;
        }
        ngx_cpystrn((u_char*)value, (u_char*)token, length + 1);
        ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : value is '%s'\n", value);
    }

    if (filed_type == Field_Burst_Frequency) {
        burst_freq_t burst_freq;
        if (parse_burst_frequency_value(value, &burst_freq) != NGX_HTTP_ACL_SUCCESS) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Invalid Burst Frequency value '%s' (expected <burst>/<rate>).", value);
            goto fail_parse_comparative_expression;
        }
    }

    exp_node->exp_str = value;
    exp_node->name_str = name;
    exp_node->op = operator_type;
    exp_node->field = filed_type;
    exp_node->exp_value = NGX_HTTP_ACL_FALSE;

    /* The field-name scratch copy was leaked (shared-memory pool) per parse. */
    mem_pool_free(pool, temp);
    return NGX_HTTP_ACL_SUCCESS;
    
fail_parse_comparative_expression:
    if (temp) {
        mem_pool_free(pool, temp);
    }
    if (name) {
        mem_pool_free(pool, name);
    }
    if(value) {
        mem_pool_free(pool, value);
    }
    return NGX_HTTP_ACL_FAIL;
}

void dump_acl_rule(acl_rule_t * acl_rule_p, ngx_log_t * log)
{
    if (acl_rule_p == NULL || log == NULL)
        return;
#ifndef NGX_HTTP_ACL_NO_DEBUG
    int i;
    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_acl_debug:    acl_rule_p is %p", (void *)acl_rule_p);
    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_acl_debug:    Action is %d", acl_rule_p->action);
    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_acl_debug:    priority is %d", acl_rule_p->priority);
    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_acl_debug:    intermediate_node_list_index is %d", acl_rule_p->acl_rule_node_list_count);
    
    for (i = 0 ; i < acl_rule_p->acl_rule_node_list_count ; i ++) {
        switch (acl_rule_p->acl_rule_node_list[i].type) {
            case ACL_RULE_TOKEN_NODE: {
                if (acl_rule_p->acl_rule_node_list[i].exp_node) {
                    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : %s, %s, %s, %d", 
                        field_str[acl_rule_p->acl_rule_node_list[i].exp_node->field], 
                        operator_str[acl_rule_p->acl_rule_node_list[i].exp_node->op], 
                        acl_rule_p->acl_rule_node_list[i].exp_node->exp_str, 
                        acl_rule_p->acl_rule_node_list[i].exp_node->exp_value);
                }
                break;
            }
            case ACL_RULE_TOKEN_AND:
                ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "AND");
                break;
            case ACL_RULE_TOKEN_OR:
                ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "OR");
                break;
            case ACL_RULE_TOKEN_LPAREN:
                ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "[");
                break;
            case ACL_RULE_TOKEN_RPAREN:
                ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "]");
                break;
            case ACL_RULE_TOKEN_END:
                ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "END");
                break;
            default:
                ngx_log_error(NGX_LOG_ERR, log, 0, "Unkown acl rule node type");
                break;
        }
        
    }
    
#endif
}


ngx_int_t parse_rule_action(char * str, acl_rule_t * acl_rule, ngx_log_t * log)
{
    if (str == NULL || acl_rule == NULL || log == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    char * str_action = ngx_strstr(str, "action");
    if (str_action == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : No action field is specified.\n");
        return NGX_HTTP_ACL_FAIL;
    }

    str_action = ngx_strstr(str_action, "=");
    if (str_action == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : No action field is specified.\n");
        return NGX_HTTP_ACL_FAIL;
    }
    
    str_action = str_action + 1;
    
    ngx_int_t action_id = ngx_atoi((u_char*)str_action, ngx_strlen(str_action));
    if (action_id == NGX_ERROR || action_id <= 0) {
        return NGX_HTTP_ACL_FAIL;
    }
    
    switch (action_id) {
        case ACTION_ALLOW:
            ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : ACTION_ALLOW\n");
            acl_rule->action = ACTION_ALLOW;
            break;
        case ACTION_DROP:
            ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : ACTION_DROP\n");
            acl_rule->action = ACTION_DROP;
            break;
        case ACTION_DROP_BLOCK:
            ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : ACTION_DROP_BLOCK\n");
            acl_rule->action = ACTION_DROP_BLOCK;
            break;
        case ACTION_DENY:
            ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : ACTION_DENY\n");
            acl_rule->action = ACTION_DENY;
            break;
        case ACTION_HCAPTCHA:
            ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : ACTION_HCAPTCHA\n");
            acl_rule->action = ACTION_HCAPTCHA;
            break;
        default:
            ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : ACTION_UNKNOWN\n");
            acl_rule->action = ACTION_UNKNOWN;
            break;
    }

    return NGX_HTTP_ACL_SUCCESS;
}

ngx_int_t parse_rule_priority(char * str, acl_rule_t * acl_rule, ngx_log_t * log)
{
    if (str == NULL || acl_rule == NULL || log == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : str is '%s'", str);

    
    char * str_priority = ngx_strstr(str, "priority");
    if (str_priority == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : No priority field is specified.\n");
        return NGX_HTTP_ACL_FAIL;
    }

    str_priority = ngx_strstr(str_priority, "=");
    if (str_priority == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : No priority field is specified.\n");
        return NGX_HTTP_ACL_FAIL;
    }
    
    str_priority = str_priority + 1;
    
    ngx_int_t action_priority = ngx_atoi((u_char*)str_priority, ngx_strlen(str_priority));
    if (action_priority == NGX_ERROR || action_priority <= 0) {
        return NGX_HTTP_ACL_FAIL;
    }
    
    acl_rule->priority = action_priority;

    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : priority is %d ", acl_rule->priority);
    
    return NGX_HTTP_ACL_SUCCESS;
}


/* Free a partially built node list (and its expression nodes) on a parse
 * failure. free_acl_rule() walks acl_rule->acl_rule_node_list, which is not
 * set until the list is complete: calling it with the count set but the list
 * still NULL crashed the worker on any malformed panel rule. */
static void abort_intermediate_list(acl_rule_t *acl_rule, acl_rule_node_t *list, int count)
{
    acl_rule->acl_rule_node_list = list;
    acl_rule->acl_rule_node_list_count = count;
    free_acl_rule(acl_rule);
    acl_rule->acl_rule_node_list = NULL;
    acl_rule->acl_rule_node_list_count = 0;
}

ngx_int_t make_intermediate_list(char * str, acl_rule_t * acl_rule, ngx_log_t * log)
{
    char delim[] = "\n"; 

    acl_rule_node_t * intermediate_node_list = NULL;
    int intermediate_node_list_index = 0;
    int capacity = 10;
    
    char * save_ptr;
    char * token = strtok_r(str, delim, &save_ptr);

    if (str == NULL || acl_rule == NULL || log == NULL) {
        goto fail_make_intermediate_list;
    }
    
    intermediate_node_list = mem_pool_calloc(&acl_rule->pool, sizeof (acl_rule_node_t) * capacity);
    if (intermediate_node_list == NULL) {
        goto fail_make_intermediate_list;
    }

    while (token != NULL) {
        int token_length = ngx_strlen(token);
        int i = 0;

        // Remove space or tab from start string and end string. ex: '  ["Header","Content-Type","is in","aaa, bbb, ccc"]  ' -> '["Header","Content-Type","is in","aaa, bbb, ccc"]'
        while ((token[i] == ' ' || token[i] == '\t') && i < token_length)
            i ++;

        token = token + i;
        token_length = ngx_strlen(token);
        i = token_length - 1;

        while ((token[i] == ' ' || token[i] == '\t') && i >= 0)
            i --;
        token[i + 1] = '\0';

        token_length = ngx_strlen(token);
        
        if (token[0] == '[') {
            if (token_length == 1) {
                intermediate_node_list[intermediate_node_list_index].type = ACL_RULE_TOKEN_LPAREN;
                intermediate_node_list_index ++;
            }
            
            else if (token[token_length - 1] == ']') {
                comparative_expression_t * exp_node = NULL;
                exp_node = mem_pool_calloc(&acl_rule->pool, sizeof (comparative_expression_t));
                if (exp_node == NULL) {
                    ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to mem calloc for exp node");
                    abort_intermediate_list(acl_rule, intermediate_node_list, intermediate_node_list_index);
                    intermediate_node_list = NULL;
                    goto fail_make_intermediate_list;
                }
                
                ngx_int_t ret = parse_comparative_expression(&acl_rule->pool, token, exp_node, log);
                if (ret != NGX_HTTP_ACL_SUCCESS) {
                    ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Invalid expression is received.");
                    /* Hand exp_node (and anything parse allocated in it) to the
                     * list so the abort path frees it too. */
                    intermediate_node_list[intermediate_node_list_index].type = ACL_RULE_TOKEN_NODE;
                    intermediate_node_list[intermediate_node_list_index].exp_node = exp_node;
                    abort_intermediate_list(acl_rule, intermediate_node_list, intermediate_node_list_index + 1);
                    intermediate_node_list = NULL;
                    goto fail_make_intermediate_list;
                }
                
                intermediate_node_list[intermediate_node_list_index].type = ACL_RULE_TOKEN_NODE;
                intermediate_node_list[intermediate_node_list_index].exp_node = exp_node;
                intermediate_node_list_index ++;
                
            }
        }
        else if (ngx_strncmp(token, "AND", 3) == 0) {
            intermediate_node_list[intermediate_node_list_index].type = ACL_RULE_TOKEN_AND;
            intermediate_node_list_index ++;
        }
        else if (ngx_strncmp(token, "OR", 2) == 0) {
            intermediate_node_list[intermediate_node_list_index].type = ACL_RULE_TOKEN_OR;
            intermediate_node_list_index ++;
        }
        else if (token_length == 1 && token[0] == ']') {
            intermediate_node_list[intermediate_node_list_index].type = ACL_RULE_TOKEN_RPAREN;
            intermediate_node_list_index ++;
        }

        if (intermediate_node_list_index >= capacity ) {
            capacity = capacity * 2;
            
            //intermediate_node_list = realloc(intermediate_node_list, (intermediate_node_list_index + 1) * sizeof (acl_rule_node_t));
            acl_rule_node_t * new_intermediate_node_list = mem_pool_calloc(&acl_rule->pool, sizeof (acl_rule_node_t) * capacity);
            if (new_intermediate_node_list == NULL) {
                ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to realloc new memory heap.");
                abort_intermediate_list(acl_rule, intermediate_node_list, intermediate_node_list_index);
                intermediate_node_list = NULL;
                goto fail_make_intermediate_list;
            }

            ngx_memcpy(new_intermediate_node_list, intermediate_node_list, sizeof (acl_rule_node_t) * intermediate_node_list_index);
            mem_pool_free(&acl_rule->pool, intermediate_node_list);
            intermediate_node_list = new_intermediate_node_list;
        }
        
        token = strtok_r(NULL, delim, &save_ptr);
    }

    intermediate_node_list[intermediate_node_list_index].type = ACL_RULE_TOKEN_END;
    intermediate_node_list_index ++;
    
    acl_rule->acl_rule_node_list_count = intermediate_node_list_index;
    acl_rule->acl_rule_node_list = intermediate_node_list;
    
    dump_acl_rule(acl_rule, log);
    
    return NGX_HTTP_ACL_SUCCESS;
    
fail_make_intermediate_list:
    if (intermediate_node_list) {
        mem_pool_free(&acl_rule->pool, intermediate_node_list);
    }
    return NGX_HTTP_ACL_FAIL;
}




ngx_int_t remove_acl_rule_list(server_acl_rule_t * server_acl_rule_p, acl_rule_list_t * acl_rule_list_p, ngx_log_t * log)
{
    if (server_acl_rule_p == NULL || acl_rule_list_p == NULL || log == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }
    
    int i = 0;

    ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : Remove acl rule with id %d", acl_rule_list_p->acl_rule_list_id);

    for (i = 0 ; i < acl_rule_list_p->acl_rule_count ; i ++) {
        acl_rule_t * acl_rule_p = &acl_rule_list_p->acl_rule_list[i];
        free_acl_rule(acl_rule_p);
        acl_rule_p = NULL;
    }

    mem_pool_free(&server_acl_rule_p->pool, acl_rule_list_p->acl_rule_list);

    acl_rule_list_p->acl_rule_list = NULL;

    acl_rule_list_t * st_next = acl_rule_list_p->next;
    acl_rule_list_t * st_prev = acl_rule_list_p->prev;

    mem_pool_free(&server_acl_rule_p->pool, acl_rule_list_p);
    acl_rule_list_p = NULL;

    if (st_prev == NULL && st_next == NULL) {
        server_acl_rule_p->head = NULL;
        server_acl_rule_p->tail = NULL;
    }
	else if (st_prev == NULL && st_next != NULL) {
        st_next->prev = NULL;
        server_acl_rule_p->head = st_next;
	}
	else if (st_prev != NULL && st_next == NULL) {
        st_prev->next = NULL;
        server_acl_rule_p->tail = st_prev;
    }
    else {
        st_prev->next = st_next;
        st_next->prev = st_prev;
    }

    return NGX_HTTP_ACL_SUCCESS;
}

ngx_int_t append_acl_rule_list(server_acl_rule_t * server_acl_rule_p, acl_rule_list_t * acl_rule_list_p, ngx_log_t * log)
{
    if (server_acl_rule_p == NULL || acl_rule_list_p == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }
    
    if (server_acl_rule_p->head == NULL || server_acl_rule_p->tail == NULL) {
        server_acl_rule_p->head  = acl_rule_list_p;
        server_acl_rule_p->tail  = acl_rule_list_p;
    } else {
        server_acl_rule_p->tail->next = acl_rule_list_p;
        acl_rule_list_p->prev = server_acl_rule_p->tail;
        server_acl_rule_p->tail = acl_rule_list_p;
    }
    return NGX_HTTP_ACL_SUCCESS;
}

ngx_int_t append_rule_into_rule_list(acl_rule_list_t * cur_acl_rule_list_p, acl_rule_t * acl_rule_p)
{
    if (cur_acl_rule_list_p == NULL || acl_rule_p == NULL)
        return NGX_HTTP_ACL_FAIL;

    int i, j;
    
    //cur_acl_rule_list_p->acl_rule_list = realloc (cur_acl_rule_list_p->acl_rule_list, (cur_acl_rule_list_p->acl_rule_count + 1) * sizeof (acl_rule_t));
    //if (cur_acl_rule_list_p->acl_rule_list == NULL)
    //    return NGX_HTTP_ACL_FAIL;


    acl_rule_t * new_acl_rule_list_p = mem_pool_calloc(&cur_acl_rule_list_p->pool, (cur_acl_rule_list_p->acl_rule_count + 1) * sizeof (acl_rule_t));
    if (new_acl_rule_list_p == NULL)
        return NGX_HTTP_ACL_FAIL;
    
    ngx_memzero(new_acl_rule_list_p, (cur_acl_rule_list_p->acl_rule_count + 1) * sizeof (acl_rule_t));
    
    if (cur_acl_rule_list_p->acl_rule_list != NULL && cur_acl_rule_list_p->acl_rule_count > 0) {
        ngx_memcpy(new_acl_rule_list_p, cur_acl_rule_list_p->acl_rule_list, (cur_acl_rule_list_p->acl_rule_count) * sizeof (acl_rule_t));
        mem_pool_free(&cur_acl_rule_list_p->pool, cur_acl_rule_list_p->acl_rule_list);
    }

    cur_acl_rule_list_p->acl_rule_list = new_acl_rule_list_p;
    ngx_memcpy(&cur_acl_rule_list_p->acl_rule_list[cur_acl_rule_list_p->acl_rule_count].pool, &acl_rule_p->pool, sizeof (mem_pool_t));
    cur_acl_rule_list_p->acl_rule_list[cur_acl_rule_list_p->acl_rule_count].action = acl_rule_p->action;
    cur_acl_rule_list_p->acl_rule_list[cur_acl_rule_list_p->acl_rule_count].priority = acl_rule_p->priority;
    cur_acl_rule_list_p->acl_rule_list[cur_acl_rule_list_p->acl_rule_count].acl_rule_node_list = acl_rule_p->acl_rule_node_list;
    cur_acl_rule_list_p->acl_rule_list[cur_acl_rule_list_p->acl_rule_count].acl_rule_node_list_count = acl_rule_p->acl_rule_node_list_count;
    cur_acl_rule_list_p->acl_rule_count ++;

    // Sort acl rules by priority

    for (i = 0 ; i < cur_acl_rule_list_p->acl_rule_count - 1 ; i ++) {
        if (cur_acl_rule_list_p->acl_rule_list[i].priority < acl_rule_p->priority)
            break;
    }

    for (j = cur_acl_rule_list_p->acl_rule_count - 1; j > i ; j --) {
        ngx_memcpy(&cur_acl_rule_list_p->acl_rule_list[j].pool, &cur_acl_rule_list_p->acl_rule_list[j-1].pool, sizeof (mem_pool_t));
        cur_acl_rule_list_p->acl_rule_list[j].action = cur_acl_rule_list_p->acl_rule_list[j-1].action;
        cur_acl_rule_list_p->acl_rule_list[j].priority = cur_acl_rule_list_p->acl_rule_list[j-1].priority;
        cur_acl_rule_list_p->acl_rule_list[j].acl_rule_node_list = cur_acl_rule_list_p->acl_rule_list[j-1].acl_rule_node_list;
        cur_acl_rule_list_p->acl_rule_list[j].acl_rule_node_list_count = cur_acl_rule_list_p->acl_rule_list[j-1].acl_rule_node_list_count;
    }
    
    ngx_memcpy(&cur_acl_rule_list_p->acl_rule_list[i].pool, &acl_rule_p->pool, sizeof (mem_pool_t));
    cur_acl_rule_list_p->acl_rule_list[i].action = acl_rule_p->action;
    cur_acl_rule_list_p->acl_rule_list[i].priority = acl_rule_p->priority;
    cur_acl_rule_list_p->acl_rule_list[i].acl_rule_node_list = acl_rule_p->acl_rule_node_list;
    cur_acl_rule_list_p->acl_rule_list[i].acl_rule_node_list_count = acl_rule_p->acl_rule_node_list_count;

    return NGX_HTTP_ACL_SUCCESS;
    
}


ngx_int_t add_acl_rule(server_acl_rule_t * server_acl_rule_p, ngx_log_t * log, int acl_rule_id, int action, int priority, char * str_rule_body)
{
    if (str_rule_body == NULL || server_acl_rule_p == NULL || log == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }
    
    acl_rule_list_t * acl_rule_list_p = server_acl_rule_p->head;
    while (acl_rule_list_p != NULL) {
        if (acl_rule_list_p->acl_rule_list_id == acl_rule_id)
            break;
        acl_rule_list_p = acl_rule_list_p->next;
    }
    
    if (acl_rule_list_p == NULL) {
        //acl_rule_list_p = calloc(1, sizeof (acl_rule_list_t));
        //if (acl_rule_list_p == NULL)
        //    return NGX_HTTP_ACL_FAIL;
        
        ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : Add new acl rule ... %p", server_acl_rule_p->pool.native_pool.slab_pool);
        
        acl_rule_list_p = mem_pool_calloc(&server_acl_rule_p->pool, sizeof (acl_rule_list_t));
        if (acl_rule_list_p == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to mem_pool_calloc new acl rule");
            return NGX_HTTP_ACL_FAIL;
        }
        
        ngx_log_debug(NGX_LOG_DEBUG_CORE, log, 0, "ngx_http_acl : acl_rule_list_p is newly created with mem_pool_calloc");
        
        ngx_memzero(acl_rule_list_p, sizeof (acl_rule_list_t));
        ngx_memcpy(&acl_rule_list_p->pool, &server_acl_rule_p->pool, sizeof(mem_pool_t));
        
        acl_rule_list_p->pool = server_acl_rule_p->pool;
        acl_rule_list_p->acl_rule_list_id = acl_rule_id;
        acl_rule_list_p->acl_rule_count = 0;
        acl_rule_list_p->acl_rule_list = NULL;
        acl_rule_list_p->prev = NULL;
        acl_rule_list_p->next = NULL;
        
        append_acl_rule_list(server_acl_rule_p, acl_rule_list_p, log);
    }

    acl_rule_t * acl_rule_p = mem_pool_calloc(&server_acl_rule_p->pool, sizeof (acl_rule_t));
    if (acl_rule_p == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to alloc acl rule");
        return NGX_HTTP_ACL_FAIL;
    }
    
    ngx_memzero(acl_rule_p, sizeof (acl_rule_t));
    ngx_memcpy(&acl_rule_p->pool, &server_acl_rule_p->pool, sizeof(mem_pool_t));
    acl_rule_p->action = action;
    acl_rule_p->priority = priority;

    if (make_intermediate_list(str_rule_body, acl_rule_p, log) != NGX_HTTP_ACL_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to make intermediate list for acl rule");
        mem_pool_free(&server_acl_rule_p->pool, acl_rule_p);
        return NGX_HTTP_ACL_FAIL;
    }
    
    if (append_rule_into_rule_list(acl_rule_list_p, acl_rule_p) != NGX_HTTP_ACL_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "ngx_http_acl : Failed to append rule in to intermediate list");
        mem_pool_free(&server_acl_rule_p->pool, acl_rule_p);
        return NGX_HTTP_ACL_FAIL;

    }
    mem_pool_free(&server_acl_rule_p->pool, acl_rule_p);
    return NGX_HTTP_ACL_SUCCESS;
}


char * ngx_http_acl_clone_c_str_len(ngx_http_request_t* r, char * src, int length) {
    if (r == NULL || r->pool == NULL || src == NULL || length <= 0) {
        return NULL;
    }
    
    char * res = ngx_palloc(r->pool, length + 1);
    if (res == NULL)
        return NULL;
    
    ngx_cpystrn((u_char*)res, (u_char*)src, length + 1);
    return res;
}


ngx_int_t parse_acl_rule(ngx_http_request_t* r, char * str_acl_rule, server_acl_rule_t * server_acl_rule_p) 
{
    int length;
    const char * delim_line = "\n";
    char * id_pointer = NULL;
    char * rules_pointer = NULL;
    char * rules_end_pointer = NULL;
    char * temp_pointer = NULL;
    char * str_id = NULL;
    char * str_rule = NULL;
    
    int id = -1, i;

    if (r == NULL || str_acl_rule == NULL || server_acl_rule_p == NULL) {
        return NGX_HTTP_ACL_FALSE;
    }

    if (str_acl_rule[0] != '{')
        return NGX_HTTP_ACL_FALSE;
    id_pointer = ngx_strstr(str_acl_rule, delim_line);
    if (id_pointer == NULL)
        return NGX_HTTP_ACL_FALSE;
    id_pointer = id_pointer + 1;

    rules_pointer = ngx_strstr(id_pointer, delim_line);
    if (rules_pointer == NULL) 
        return NGX_HTTP_ACL_FALSE;

    length = rules_pointer - id_pointer;

    str_id = ngx_http_acl_clone_c_str_len(r, id_pointer, length - 1); // remove last ,
    if (str_id == NULL)
        return NGX_HTTP_ACL_FALSE;

    temp_pointer = ngx_strstr(str_id, "="); // id = 12
    if (temp_pointer == NULL)
        return NGX_HTTP_ACL_FALSE;

    temp_pointer = temp_pointer + 1;
    
    id = ngx_atoi((u_char*)temp_pointer, ngx_strlen(temp_pointer));
    if (id == NGX_ERROR || id <= 0) {
        return NGX_HTTP_ACL_FAIL;
    }

    rules_pointer = ngx_strstr(rules_pointer , "{");
    if (rules_pointer == NULL)
        return NGX_HTTP_ACL_FALSE;
    
    acl_rule_list_t * acl_rule_list_p = server_acl_rule_p->head;
    while (acl_rule_list_p != NULL) {
        if (acl_rule_list_p->acl_rule_list_id == id)
            break;
        acl_rule_list_p = acl_rule_list_p->next;
    }
    
    if (ngx_strstr(rules_pointer, "{{") == NULL) {
        //Remove current ACL rule with id
        ngx_log_debug(NGX_LOG_DEBUG_CORE, r->connection->log, 0, "Trying to remove ACL rule with id %d", id);
        
        if (acl_rule_list_p == NULL) {
            ngx_log_debug(NGX_LOG_DEBUG_CORE, r->connection->log, 0, "There is no acl rule with id = %d", id);
            return NGX_HTTP_ACL_TRUE;
        }
        // Remove current ACL rule list.
        remove_acl_rule_list(server_acl_rule_p, acl_rule_list_p, r->connection->log);
        return NGX_HTTP_ACL_TRUE;
    }
    
    //acl_rule_list_t * cur_acl_rule_list_p = calloc(1, sizeof (acl_rule_list_t));
    acl_rule_list_t * cur_acl_rule_list_p = mem_pool_calloc(&server_acl_rule_p->pool, sizeof (acl_rule_list_t));
    if (cur_acl_rule_list_p == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "Failed to alloc acl rule list");
        return NGX_HTTP_ACL_FALSE;
    }
    
    ngx_memzero(cur_acl_rule_list_p, sizeof(acl_rule_list_t));
    ngx_memcpy(&cur_acl_rule_list_p->pool, &server_acl_rule_p->pool, sizeof (mem_pool_t));
    cur_acl_rule_list_p->acl_rule_list_id = id;
    cur_acl_rule_list_p->acl_rule_count = 0;
    cur_acl_rule_list_p->acl_rule_list = NULL;
    cur_acl_rule_list_p->prev = NULL;
    cur_acl_rule_list_p->next = NULL;
    
    while (rules_pointer != NULL) {
        rules_pointer = ngx_strstr(rules_pointer, "{{");
        if (rules_pointer == NULL)
            break;

        rules_pointer += 2;
        rules_end_pointer = ngx_strstr(rules_pointer, "}}");
        if (rules_end_pointer == NULL)
            break;
        
        length = rules_end_pointer - rules_pointer;
        
        str_rule = ngx_http_acl_clone_c_str_len(r, rules_pointer, length); // rules body

        if (str_rule == NULL)
            return NGX_HTTP_ACL_FALSE;

        //acl_rule_t * acl_rule_p = calloc (1, sizeof (acl_rule_t));
        acl_rule_t * acl_rule_p = mem_pool_calloc(&server_acl_rule_p->pool, sizeof (acl_rule_t));
        if (acl_rule_p == NULL)
            return NGX_HTTP_ACL_FALSE;
        ngx_memzero(acl_rule_p, sizeof(acl_rule_t));
        ngx_memcpy(&acl_rule_p->pool, &server_acl_rule_p->pool, sizeof(mem_pool_t));
        
        if (parse_rule_action(str_rule, acl_rule_p, r->connection->log) != NGX_HTTP_ACL_SUCCESS)
            return NGX_HTTP_ACL_FALSE;

        if (parse_rule_priority(str_rule, acl_rule_p, r->connection->log) != NGX_HTTP_ACL_SUCCESS)
            return NGX_HTTP_ACL_FALSE;

        char * str_rule_body = ngx_strstr(str_rule,"[");
        if (str_rule_body == NULL)
            return NGX_HTTP_ACL_FALSE;
        
        if (make_intermediate_list(str_rule_body, acl_rule_p, r->connection->log) != NGX_HTTP_ACL_SUCCESS) {
            if (acl_rule_p) {
                mem_pool_free(&server_acl_rule_p->pool, acl_rule_p);
            }

            for (i = 0 ; i < cur_acl_rule_list_p->acl_rule_count ; i ++) {
                acl_rule_t * acl_rule_p = &cur_acl_rule_list_p->acl_rule_list[i];
                free_acl_rule(acl_rule_p);
            }
            
            mem_pool_free(&server_acl_rule_p->pool, cur_acl_rule_list_p->acl_rule_list);
            mem_pool_free(&server_acl_rule_p->pool, cur_acl_rule_list_p);
            
            return NGX_HTTP_ACL_FALSE;
        }

        append_rule_into_rule_list(cur_acl_rule_list_p, acl_rule_p);
        
        if (acl_rule_p) {
            mem_pool_free(&server_acl_rule_p->pool, acl_rule_p);
        }
        
        rules_pointer = rules_end_pointer;
    }

    //Replace acl_rule_list in server calc rule.
    remove_acl_rule_list(server_acl_rule_p, acl_rule_list_p, r->connection->log);
    append_acl_rule_list(server_acl_rule_p, cur_acl_rule_list_p, r->connection->log);
    
    return NGX_HTTP_ACL_TRUE;
}

void ngx_http_acl_utarray_ngx_str_ctor(void *dst, const void *src) {
    if (dst == NULL || src == NULL) {
        return;
    }
    
    ngx_str_t* _dst = (ngx_str_t*)dst;
    const ngx_str_t* _src = (const ngx_str_t*)src;

    if (_src->data == NULL) {
        _dst->data = NULL;
        _dst->len = 0;
        return;
    }
    
    _dst->data = malloc(sizeof(u_char) * (_src->len + 1));
    if (_dst->data == NULL) {
        _dst->len = 0;
        return;
    }
    
    ngx_memcpy(_dst->data, _src->data, sizeof(u_char) * _src->len);
    _dst->data[_src->len] = '\0';
    _dst->len = _src->len;
}


void ngx_http_acl_utarray_ngx_str_dtor(void* elt) {
    if (elt == NULL) {
        return;
    }
    ngx_str_t* _elt = (ngx_str_t*)elt;
    if (_elt->data != NULL) {
        free(_elt->data);
        _elt->data = NULL;
    }
}

char* ngx_http_acl_to_c_str(u_char* destination, ngx_str_t ngx_str) {
    if (destination == NULL || ngx_str.data == NULL) {
        return NULL;
    }
    if (ngx_str.len > NGX_HTTP_ACL_RULE_MAX_LEN) {
        return NULL;
    }
    ngx_memcpy(destination, ngx_str.data, ngx_str.len);
    destination[ngx_str.len] = '\0';
    return (char*)destination + ngx_str.len;
}

ngx_int_t convert_ip_to_c_str(inx_addr_t addr, char *str, int mode) {
    if (str == NULL)
        return NGX_HTTP_ACL_FAIL;

    if (mode == AF_INET) {
        inet_ntop(AF_INET, &(addr), str, INET_ADDRSTRLEN);
        return NGX_HTTP_ACL_SUCCESS;
    } 
#if (NGX_HAVE_INET6)
    else if (mode == AF_INET6) {
        inet_ntop(AF_INET6, &(addr), str, INET6_ADDRSTRLEN);
        return NGX_HTTP_ACL_SUCCESS;
    }
#endif

    return NGX_HTTP_ACL_FAIL;
}

void make_lower_case_str(char *str) 
{
    int i;
    int length = ngx_strlen(str);

    for (i = 0 ; i < length ; i ++) {
        if (str[i] >= 'A' && str[i] <= 'Z')
            str[i] = str[i] + ('a' - 'A');
    }
}

void remove_space_in_str(char *str) {
    char* dest = str;

    while (*str != '\0') {
        if (*str != ' ') {
            *dest++ = *str;
        }
        str++;
    }

    *dest = '\0';
}

/* ASCII A-Z folding, as make_lower_case_str() does. The compare helpers
 * below used to lowercase pool copies of both strings on every call (two
 * allocations per header per Host-scoped rule); they now compare in place
 * with the same result. */
static ngx_inline u_char acl_lower(u_char c)
{
    return (c >= 'A' && c <= 'Z') ? (u_char) (c + ('a' - 'A')) : c;
}

ngx_int_t check_contains_in_str(ngx_http_request_t* r, char *small_str, char * big_str, int case_sensitive) {
    if (small_str == NULL || big_str == NULL)
        return NGX_HTTP_ACL_FAIL;

    if (case_sensitive == NGX_HTTP_ACL_TRUE) {
        if (ngx_strstr(big_str, small_str) != NULL)
            return NGX_HTTP_ACL_SUCCESS;
        else
            return NGX_HTTP_ACL_FAIL;
    }

    /* Case-insensitive strstr (an empty small_str matches, as strstr does). */
    const u_char *b = (const u_char *) big_str;
    const u_char *s = (const u_char *) small_str;
    for (;; b++) {
        size_t k = 0;
        while (s[k] != '\0' && acl_lower(b[k]) == acl_lower(s[k]))
            k++;
        if (s[k] == '\0')
            return NGX_HTTP_ACL_SUCCESS;
        if (*b == '\0')
            return NGX_HTTP_ACL_FAIL;
    }
}

ngx_int_t check_http_request_method_in_str(ngx_http_request_t * r, char * str_value) {
    if (str_value == NULL)
        return NGX_HTTP_ACL_FAIL;

    u_char str_method[64];
    u_char * p;
    int len = 0;
    
    str_method[0] = '\0';
    
    switch (r->method) {
        case NGX_HTTP_GET:
            p = ngx_snprintf(str_method, 32, "GET");
            len = p - str_method;
            break;
        case NGX_HTTP_HEAD:
            p = ngx_snprintf(str_method, 32, "HEAD");
            len = p - str_method;
            break;
        case NGX_HTTP_POST:
            p = ngx_snprintf(str_method, 32, "POST");
            len = p - str_method;
            break;
        case NGX_HTTP_PUT:
            p = ngx_snprintf(str_method, 32, "PUT");
            len = p - str_method;
            break;
        case NGX_HTTP_DELETE:
            p = ngx_snprintf(str_method, 32, "DELETE");
            len = p - str_method;
            break;
        case NGX_HTTP_MKCOL:
            p = ngx_snprintf(str_method, 32, "MKCOL");
            len = p - str_method;
            break;
        case NGX_HTTP_COPY:
            p = ngx_snprintf(str_method, 32, "COPY");
            len = p - str_method;
            break;
        case NGX_HTTP_MOVE:
            p = ngx_snprintf(str_method, 32, "MOVE");
            len = p - str_method;
            break;
        case NGX_HTTP_OPTIONS:
            p = ngx_snprintf(str_method, 32, "OPTIONS");
            len = p - str_method;
            break;
        case NGX_HTTP_PROPFIND:
            p = ngx_snprintf(str_method, 32, "PROPFIND");
            len = p - str_method;
            break;
        case NGX_HTTP_PROPPATCH:
            p = ngx_snprintf(str_method, 32, "PROPPATCH");
            len = p - str_method;
            break;
        case NGX_HTTP_LOCK:
            p = ngx_snprintf(str_method, 32, "LOCK");
            len = p - str_method;
            break;
        case NGX_HTTP_UNLOCK:
            p = ngx_snprintf(str_method, 32, "UNLOCK");
            len = p - str_method;
            break;
        case NGX_HTTP_PATCH:
            p = ngx_snprintf(str_method, 32, "PATCH");
            len = p - str_method;
            break;
        case NGX_HTTP_TRACE:
            p = ngx_snprintf(str_method, 32, "TRACE");
            len = p - str_method;
            break;
        case NGX_HTTP_CONNECT:
            p = ngx_snprintf(str_method, 32, "CONNECT");
            len = p - str_method;
            break;
        default:
            return NGX_HTTP_ACL_FAIL;
            break;
    }

    char * clone_str = ngx_http_acl_clone_c_str(r, str_value);
    if (clone_str == NULL)
        return NGX_HTTP_ACL_FAIL;
    
    remove_space_in_str(clone_str);
    
    // Split ip_addr_list with comma
    char *save_ptr;
    char *token = strtok_r(clone_str, ",", &save_ptr);
    
    while (token != NULL) {
        
        if (ngx_strncmp(str_method, token, len) == 0) {
            return NGX_HTTP_ACL_SUCCESS;
        }
        
        token = strtok_r(NULL, ",", &save_ptr);
    }

    return NGX_HTTP_ACL_FAIL;
    
}

ngx_int_t ngx_http_acl_str_split(ngx_pool_t * pool, ngx_str_t* str, u_char sep, size_t max_len, UT_array** array) {
    if (array == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    UT_icd icd = ngx_http_acl_make_utarray_ngx_str_icd();
    utarray_new(*array,&icd);

    if (str == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    ngx_str_t temp_str;
    temp_str.data = ngx_palloc(pool, sizeof(u_char) * (max_len + 1));
    ngx_memzero(temp_str.data, sizeof(u_char) * (max_len + 1));
    size_t str_index = 0;

    for (size_t i = 0; i < str->len; i++) {
        u_char c = str->data[i];
        if (c != sep) {
            if (str_index >= max_len) {
                return NGX_HTTP_ACL_FAIL;
            }
            temp_str.data[str_index++] = c;
        } else {
            temp_str.data[str_index] = '\0';
            temp_str.len = str_index;
            utarray_push_back(*array, &temp_str);
            str_index = 0;
        }
    }

    if (str_index != 0) {
        temp_str.data[str_index] = '\0';
        temp_str.len = str_index;
        utarray_push_back(*array, &temp_str);
        str_index = 0;
    }

    return NGX_HTTP_ACL_SUCCESS;
}

ngx_int_t compare_cookie_in_cookie_list(ngx_http_request_t* r, char * str_cookie, char *str_cookie_list) {
    if (str_cookie == NULL || str_cookie_list == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    char * str_temp = ngx_http_acl_clone_c_str(r, str_cookie_list);

    if (str_temp == NULL)
        return NGX_HTTP_ACL_FAIL;
    
    remove_space_in_str(str_temp);
    
    char *save_ptr;
    char *token = strtok_r(str_temp, ",", &save_ptr);
    
    while (token != NULL) {
        if (ngx_strcmp(str_cookie, token) == 0) {
            return NGX_HTTP_ACL_SUCCESS;
        }
        /* Same delimiter as the first call: ";" made every cookie after the
         * first one in the rule's list unmatchable. */
        token = strtok_r(NULL, ",", &save_ptr);
    }
    return NGX_HTTP_ACL_FAIL;
}

ngx_int_t compare_header_value_in_list(ngx_http_request_t* r, char * str_value, char *str_value_list) {
    if (str_value == NULL || str_value_list == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    /* Same result as copying the list, removing every ' ', splitting it on
     * ',' (empty tokens skipped) and comparing each token case-insensitively
     * with str_value, without the copy: spaces are skipped while comparing. */
    const u_char *p = (const u_char *) str_value_list;
    for (;;) {
        const u_char *v = (const u_char *) str_value;
        ngx_int_t nonempty = 0, equal = 1;
        while (*p != ',' && *p != '\0') {
            u_char c = *p++;
            if (c == ' ')
                continue;
            nonempty = 1;
            if (equal) {
                if (*v != '\0' && acl_lower(*v) == acl_lower(c))
                    v++;
                else
                    equal = 0;
            }
        }
        if (nonempty && equal && *v == '\0')
            return NGX_HTTP_ACL_SUCCESS;
        if (*p == '\0')
            return NGX_HTTP_ACL_FAIL;
        p++;
    }
}

ngx_int_t compare_ip_in_ip_list(ngx_http_request_t* r, char * ip_addr, char *ip_addr_list) {
    if (ip_addr == NULL || ip_addr_list == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    /* Parse the client once; ngx_ptocidr/ngx_cidr_match handle IPv4 and IPv6
     * entries (plain address = full-length prefix, family must match). */
    ngx_addr_t client;
    if (ngx_parse_addr(r->pool, &client, (u_char *) ip_addr, ngx_strlen(ip_addr)) != NGX_OK) {
        return NGX_HTTP_ACL_FAIL;
    }

    char * str_temp = ngx_http_acl_clone_c_str(r, ip_addr_list);

    if (str_temp == NULL)
        return NGX_HTTP_ACL_FAIL;
    
    remove_space_in_str(str_temp);

    // Split ip_addr_list with comma
    char *save_ptr;
    char *token = strtok_r(str_temp, ",", &save_ptr);
    
    while (token != NULL) {
        if (*token != '\0') {
            /* Panel "all IPs" wildcard */
            if (token[0] == '*' && token[1] == '\0') {
                return NGX_HTTP_ACL_SUCCESS;
            }
            ngx_str_t   text = { ngx_strlen(token), (u_char *) token };
            ngx_cidr_t  cidr;
            ngx_int_t   rc = ngx_ptocidr(&text, &cidr);
            if (rc == NGX_OK || rc == NGX_DONE) {
                ngx_array_t one;
                one.elts = &cidr;
                one.nelts = 1;
                one.size = sizeof(ngx_cidr_t);
                one.nalloc = 1;
                one.pool = r->pool;
                if (ngx_cidr_match(client.sockaddr, &one) == NGX_OK) {
                    return NGX_HTTP_ACL_SUCCESS;
                }
            }
        }
        token = strtok_r(NULL, ",", &save_ptr);
    }
    return NGX_HTTP_ACL_FAIL;
}

ngx_int_t compare_regex(ngx_http_request_t* r, char *regex_str, char *str) {
    if (regex_str == NULL || str == NULL || r == NULL || r->pool == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    ngx_regex_compile_t   rc;
    u_char                errstr[NGX_MAX_CONF_ERRSTR];
    ngx_memzero(&rc, sizeof(ngx_regex_compile_t));

    rc.pattern.data = (u_char *) regex_str;
    rc.pattern.len  = ngx_strlen(regex_str);
    rc.pool         = r->pool;
    rc.err.len      = NGX_MAX_CONF_ERRSTR;
    rc.err.data     = errstr;

    if (ngx_regex_compile(&rc) != NGX_OK || rc.regex == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ngx_http_acl: failed to compile regex \"%s\": %s",
                      regex_str, rc.err.data ? (char *)rc.err.data : "unknown error");
        return NGX_HTTP_ACL_FAIL;
    }

    int captures[(1 + 16) * 3]; /* support a few capture groups if needed */

    ngx_str_t subject;
    subject.data = (u_char *) str;
    subject.len  = ngx_strlen(str);

    ngx_int_t n = ngx_regex_exec(rc.regex, &subject,
                                 captures,
                                 (ngx_uint_t) (sizeof(captures) / sizeof(captures[0])));

    if (n >= 0) {
        return NGX_HTTP_ACL_SUCCESS;
    }

    if (n != NGX_REGEX_NO_MATCHED) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ngx_http_acl: regex match error for \"%s\"", regex_str);
    }

    return NGX_HTTP_ACL_FAIL;
}

#if (NGX_PCRE2)

/* Compiled code (and JIT bookkeeping) is carved from the rule-copy pool; the
 * pool's cleanup frees the JIT executable memory, the pool frees the rest. */
static void *acl_regex_pool_malloc(size_t size, void *data)
{
    return ngx_palloc((ngx_pool_t *) data, size);
}

static void acl_regex_pool_free(void *p, void *data)
{
    (void) p;
    (void) data;
}

static void acl_regex_cleanup(void *data)
{
    pcre2_code_free((pcre2_code *) data);
}

/* JIT has a small fixed stack; retry like the interpreter nginx used before. */
static ngx_int_t acl_regex_exec_nojit(ngx_regex_t *re, ngx_str_t *s)
{
    pcre2_match_data *md = pcre2_match_data_create(1, NULL);
    if (md == NULL)
        return PCRE2_ERROR_NOMEMORY;
    int n = pcre2_match(re, s->data, s->len, 0, PCRE2_NO_JIT, md, NULL);
    pcre2_match_data_free(md);
    return n;
}

#endif

/*
 * Compile an Operator_regex pattern once, into `pool` (the per-worker rule
 * copy), with the same options compare_regex() uses (none: case-sensitive,
 * unanchored). Under PCRE2 the code is also JIT-compiled when available.
 * On failure *out stays NULL and the caller falls back to compare_regex().
 */
ngx_int_t ngx_http_acl_regex_precompile(ngx_pool_t *pool, const char *regex_str, void **out, ngx_log_t *log)
{
    *out = NULL;
    if (pool == NULL || regex_str == NULL)
        return NGX_ERROR;

#if (NGX_PCRE2)
    pcre2_general_context *gctx = pcre2_general_context_create(acl_regex_pool_malloc, acl_regex_pool_free, pool);
    if (gctx == NULL)
        return NGX_ERROR;
    pcre2_compile_context *cctx = pcre2_compile_context_create(gctx);
    if (cctx == NULL)
        return NGX_ERROR;

    int errcode;
    PCRE2_SIZE erroff;
    pcre2_code *re = pcre2_compile((PCRE2_SPTR) regex_str, ngx_strlen(regex_str), 0, &errcode, &erroff, cctx);
    if (re == NULL) {
        u_char errstr[128];
        pcre2_get_error_message(errcode, errstr, sizeof(errstr));
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "ngx_http_acl: regex \"%s\" not precompiled: %s at offset %uz",
                      regex_str, errstr, (size_t) erroff);
        return NGX_ERROR;
    }

    ngx_pool_cleanup_t *cln = ngx_pool_cleanup_add(pool, 0);
    if (cln == NULL) {
        pcre2_code_free(re);
        return NGX_ERROR;
    }
    cln->handler = acl_regex_cleanup;
    cln->data = re;

    /* Not fatal: pcre2_match() falls back to the interpreter. */
    (void) pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);

    *out = re;
    return NGX_OK;
#else
    ngx_regex_compile_t rc;
    u_char              errstr[NGX_MAX_CONF_ERRSTR];
    ngx_memzero(&rc, sizeof(ngx_regex_compile_t));
    rc.pattern.data = (u_char *) regex_str;
    rc.pattern.len  = ngx_strlen(regex_str);
    rc.pool         = pool;
    rc.err.len      = NGX_MAX_CONF_ERRSTR;
    rc.err.data     = errstr;
    if (ngx_regex_compile(&rc) != NGX_OK || rc.regex == NULL) {
        ngx_log_error(NGX_LOG_WARN, log, 0, "ngx_http_acl: regex \"%s\" not precompiled: %V",
                      regex_str, &rc.err);
        return NGX_ERROR;
    }
    *out = rc.regex;
    return NGX_OK;
#endif
}

/* Operator_regex evaluation: exec the precompiled regex, or compile on demand. */
ngx_int_t compare_regex_node(ngx_http_request_t* r, comparative_expression_t *exp_node, char *str) {
    if (exp_node == NULL)
        return NGX_HTTP_ACL_FAIL;
    if (exp_node->regex == NULL)
        return compare_regex(r, exp_node->exp_str, str);
    if (str == NULL || r == NULL || r->connection == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    ngx_regex_t *re = exp_node->regex;
    ngx_str_t subject;
    subject.data = (u_char *) str;
    subject.len  = ngx_strlen(str);

    ngx_int_t n = ngx_regex_exec(re, &subject, NULL, 0);
#if (NGX_PCRE2)
    if (n == PCRE2_ERROR_JIT_STACKLIMIT)
        n = acl_regex_exec_nojit(re, &subject);
#endif
    if (n >= 0) {
        return NGX_HTTP_ACL_SUCCESS;
    }

    if (n != NGX_REGEX_NO_MATCHED) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ngx_http_acl: regex match error for \"%s\"", exp_node->exp_str);
    }

    return NGX_HTTP_ACL_FAIL;
}

char *ngx_http_acl_clone_c_str(ngx_http_request_t* r, char * src) {
    if (src == NULL)
        return NULL;
    
    int length = ngx_strlen((const char *)src);
    char * res = ngx_palloc(r->pool, length + 1);
    if (res == NULL)
        return NULL;

    ngx_memcpy(res, src, length);
    res[length] = '\0';
    return res;
}


ngx_int_t compare_case_insensitive(ngx_http_request_t* r, char * str1, char *str2) {
    if (str1 == NULL || str2 == NULL)
        return NGX_HTTP_ACL_FAIL;

    const u_char *a = (const u_char *) str1;
    const u_char *b = (const u_char *) str2;
    for (;;) {
        u_char ca = acl_lower(*a++), cb = acl_lower(*b++);
        if (ca != cb)
            return NGX_HTTP_ACL_FAIL;
        if (ca == '\0')
            return NGX_HTTP_ACL_SUCCESS;
    }
}


ngx_int_t ngx_http_acl_rand_str(u_char* dest, size_t len) {
    if (dest == NULL || len == 0) {
        return NGX_HTTP_ACL_FAIL;
    }

    for (size_t i = 0; i < len; i++) {
        //uint32_t num = randombytes_uniform(52);
        uint32_t num = ngx_random() % 52;
        if (num < 26) {
            dest[i] = (unsigned char)'A' + (unsigned char)num;
        } else {
            dest[i] = (unsigned char)'a' + (unsigned char)(num - 26);
        }
    }

    dest[len] = '\0';

    return NGX_HTTP_ACL_SUCCESS;
}

ngx_int_t parse_request_frequency_value(char *str, request_freq_t *req_freq_p) {
    if (str == NULL || req_freq_p == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    // Find "times" keyword
    char *times_ptr = ngx_strstr(str, "times");
    if (times_ptr == NULL || times_ptr == str) {
        return NGX_HTTP_ACL_FAIL;
    }

    // Parse the count before "times"
    ngx_str_t count_str;
    count_str.data = (u_char *)str;
    count_str.len = times_ptr - str;

    ngx_int_t count = ngx_atoi(count_str.data, count_str.len);
    if (count == NGX_ERROR || count <= 0) {
        return NGX_HTTP_ACL_FAIL;
    }
    req_freq_p->count = count;

    // Move past "times" and look for '/'
    char *slash_ptr = strchr(times_ptr + 5, '/'); // +5 to skip "times"
    if (slash_ptr == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    // Parse the duration after '/'
    char *duration_str = slash_ptr + 1;
    size_t duration_len = strlen(duration_str);
    if (duration_len == 0) {
        return NGX_HTTP_ACL_FAIL;
    }

    ngx_int_t multiplier = 1; // Default is seconds
    char unit = duration_str[duration_len - 1];

    if (unit == 's' || unit == 'm' || unit == 'h') {
        duration_len--; // Exclude the unit character
        switch (unit) {
            case 's':
                multiplier = 1;
                break;
            case 'm':
                multiplier = 60;
                break;
            case 'h':
                multiplier = 3600;
                break;
            default:
                return NGX_HTTP_ACL_FAIL;
        }
    }

    if (duration_len == 0) {
        return NGX_HTTP_ACL_FAIL;
    }

    ngx_str_t dur_str;
    dur_str.data = (u_char *)duration_str;
    dur_str.len = duration_len;

    ngx_int_t duration = ngx_atoi(dur_str.data, dur_str.len);
    if (duration == NGX_ERROR || duration <= 0) {
        return NGX_HTTP_ACL_FAIL;
    }

    req_freq_p->duration = duration * multiplier;

    return NGX_HTTP_ACL_SUCCESS;
}


/* "<burst>/<rate>", e.g. "20/50": burst >= 0, rate > 0 (requests/second). */
ngx_int_t parse_burst_frequency_value(char *str, burst_freq_t *burst_freq_p) {
    if (str == NULL || burst_freq_p == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    char *slash_ptr = strchr(str, '/');
    if (slash_ptr == NULL || slash_ptr == str || slash_ptr[1] == '\0') {
        return NGX_HTTP_ACL_FAIL;
    }

    ngx_int_t burst = ngx_atoi((u_char *) str, slash_ptr - str);
    ngx_int_t rate = ngx_atoi((u_char *) slash_ptr + 1, ngx_strlen(slash_ptr + 1));
    if (burst == NGX_ERROR || rate == NGX_ERROR || rate <= 0
        || burst > 1000000 || rate > 1000000)
    {
        return NGX_HTTP_ACL_FAIL;
    }

    burst_freq_p->burst = (int) burst;
    burst_freq_p->rate = (int) rate;
    return NGX_HTTP_ACL_SUCCESS;
}

ngx_int_t parse_response_code(char * str, int * code)
{
    int ret_code = 0;
    if (str == NULL || code == NULL)
        return NGX_HTTP_ACL_FAIL;

    ret_code = ngx_atoi((u_char*)str, ngx_strlen(str));
    if (ret_code == NGX_ERROR || ret_code <= 0) {
        return NGX_HTTP_ACL_FAIL;
    }

    if (!(ret_code >= 100 && ret_code < 600)) 
        return NGX_HTTP_ACL_FAIL;

    *code = ret_code;
    
    return NGX_HTTP_ACL_SUCCESS;
}

ngx_int_t ngx_http_acl_get_max_request_freq_time(server_acl_rule_t * server_acl_rule_p)
{
    int i, j;
    ngx_int_t ret_value = -1;
    
    if (server_acl_rule_p == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }
    
    acl_rule_list_t * acl_rule_list_p = server_acl_rule_p->head;

    while (acl_rule_list_p != NULL) {
        for (i = 0 ; i < acl_rule_list_p->acl_rule_count ; i ++) {
            acl_rule_t * acl_rule_p = &acl_rule_list_p->acl_rule_list[i];
            for (j = 0 ; j < acl_rule_p->acl_rule_node_list_count ; j ++) {
                acl_rule_node_t * intermediate_node_p = &acl_rule_p->acl_rule_node_list[j];
                if (intermediate_node_p->type == ACL_RULE_TOKEN_NODE 
                    && intermediate_node_p->exp_node 
                    && intermediate_node_p->exp_node->field == Field_Request_Frequency) {
                    request_freq_t req_freq;
                    if (parse_request_frequency_value(intermediate_node_p->exp_node->exp_str, &req_freq) == NGX_HTTP_ACL_SUCCESS) {
                        if (req_freq.duration > ret_value)
                            ret_value = req_freq.duration;
                    }
                } else if (intermediate_node_p->type == ACL_RULE_TOKEN_NODE
                    && intermediate_node_p->exp_node
                    && intermediate_node_p->exp_node->field == Field_Burst_Frequency) {
                    /* Burst rules read the same per-IP request history. */
                    if (ACL_BURST_WINDOW > ret_value)
                        ret_value = ACL_BURST_WINDOW;
                }
            }
        }
        acl_rule_list_p = acl_rule_list_p->next;
    }
    
    return ret_value;
}

ngx_int_t ngx_http_acl_get_max_response_freq_time(server_acl_rule_t * server_acl_rule_p)
{
    int i, j;
    ngx_int_t ret_value = -1;
    
    if (server_acl_rule_p == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }
    
    acl_rule_list_t * acl_rule_list_p = server_acl_rule_p->head;

    while (acl_rule_list_p != NULL) {
        for (i = 0 ; i < acl_rule_list_p->acl_rule_count ; i ++) {
            acl_rule_t * acl_rule_p = &acl_rule_list_p->acl_rule_list[i];
            for (j = 0 ; j < acl_rule_p->acl_rule_node_list_count ; j ++) {
                acl_rule_node_t * intermediate_node_p = &acl_rule_p->acl_rule_node_list[j];
                if (intermediate_node_p->type == ACL_RULE_TOKEN_NODE 
                    && intermediate_node_p->exp_node 
                    && intermediate_node_p->exp_node->field == Field_Response_Frequency) {
                    
                    request_freq_t req_freq;
                    if (parse_request_frequency_value(intermediate_node_p->exp_node->exp_str, &req_freq) == NGX_HTTP_ACL_SUCCESS) {
                        if (req_freq.duration > ret_value)
                            ret_value = req_freq.duration;
                    }
                }
            }
        }
        acl_rule_list_p = acl_rule_list_p->next;
    }
    
    return ret_value;
}


ngx_int_t ngx_http_acl_update_response_codes(server_acl_rule_t * server_acl_rule_p, int code) {
    int i = 0;
    for (i = 0 ; i < (int)server_acl_rule_p->header_out_code_count ; i ++) {
        if (server_acl_rule_p->header_out_codes[i] == code) {
            return NGX_HTTP_ACL_SUCCESS;  /* already registered */
        }
    }
    /* The old "% MAX" wrap overwrote codes and shrank the count, so the log
     * phase stopped recording some registered codes. */
    if (server_acl_rule_p->header_out_code_count >= MAX_HEADER_CODE_COUNT) {
        return NGX_HTTP_ACL_FAIL;
    }
    server_acl_rule_p->header_out_codes[server_acl_rule_p->header_out_code_count] = code;
    server_acl_rule_p->header_out_code_count ++;

    return NGX_HTTP_ACL_SUCCESS;
}
ngx_int_t ngx_http_acl_get_response_codes(server_acl_rule_t * server_acl_rule_p)
{
    int i, j;
    
    if (server_acl_rule_p == NULL) {
        return NGX_HTTP_ACL_FAIL;
    }

    /* Rebuild from the current rules (was appended to on every rule add). */
    server_acl_rule_p->header_out_code_count = 0;
    
    acl_rule_list_t * acl_rule_list_p = server_acl_rule_p->head;

    while (acl_rule_list_p != NULL) {
        for (i = 0 ; i < acl_rule_list_p->acl_rule_count ; i ++) {
            acl_rule_t * acl_rule_p = &acl_rule_list_p->acl_rule_list[i];
            for (j = 0 ; j < acl_rule_p->acl_rule_node_list_count ; j ++) {
                acl_rule_node_t * intermediate_node_p = &acl_rule_p->acl_rule_node_list[j];
                if (intermediate_node_p->type == ACL_RULE_TOKEN_NODE 
                    && intermediate_node_p->exp_node 
                    && intermediate_node_p->exp_node->field == Field_Response_Frequency) {
                    int code = 0;
                    if (parse_response_code(intermediate_node_p->exp_node->name_str, &code) == NGX_HTTP_ACL_SUCCESS) {
                        ngx_http_acl_update_response_codes(server_acl_rule_p, code);
                    }
                }
            }
        }
        
        acl_rule_list_p = acl_rule_list_p->next;
    }
    
    return NGX_HTTP_ACL_SUCCESS;
}


void ngx_http_acl_get_ctx_and_conf(ngx_http_request_t* r, ngx_http_acl_main_conf_t** conf, ngx_http_acl_ctx_t** ctx) {
    if (ctx != NULL) {
        *ctx = NULL;
        *ctx = ngx_http_get_module_ctx(r, ngx_http_acl_module);
        if (*ctx == NULL) {
            ngx_http_cleanup_t* cln = NULL;
            for (cln = r->cleanup; cln != NULL; cln = cln->next) {
                if (cln->handler == ngx_http_acl_handler_cleanup) {
                    *ctx = cln->data;
                }
            }
        }
    }
    if (conf != NULL) {
        *conf = ngx_http_get_module_main_conf(r, ngx_http_acl_module);
    }
}

ngx_int_t ngx_http_acl_parse_time(u_char* str) {
    ngx_int_t ret = 0;
    size_t len = ngx_strlen(str);
    
    if (len == 1) {
        switch (str[0]) {
            case 's': return 1; break;
            case 'm': return 1 * 60; break;
            case 'h': return 1 * 60 * 60; break;
            case 'd': return 1 * 60 * 60 * 24; break;
            default: return NGX_ERROR; break;
        }
    }

    if (len < 2) {
        return NGX_ERROR;
    }

    ret = ngx_atoi(str, len - 1);
    if (ret == NGX_ERROR || ret <= 0) {
        return NGX_ERROR;
    }

    switch (str[len - 1]) {
        case 's': ret *= 1; break;
        case 'm': ret *= 1 * 60; break;
        case 'h': ret *= 1 * 60 * 60; break;
        case 'd': ret *= 1 * 60 * 60 * 24; break;
        default: return NGX_ERROR; break;
    }

    return ret;
}


time_node_t * ngx_http_alloc_time_node (ngx_http_request_t * r, mem_pool_t * pool) {
    time_node_t * time_node = mem_pool_calloc(pool, sizeof (time_node_t));
    
    if (time_node == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "ngx_http_acl : Failed to alloc time node");
        return NULL;
    }
    
    time_node->next = NULL;
    time_node->prev = NULL;
    time_node->time = time(NULL);
    time_node->count = 1;

    return time_node;
}

